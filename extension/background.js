// proxkey — background service worker (MV3).
//
// Responsibilities:
//  - Own the single native-messaging port to "com.raven.proxkey".
//  - request/response multiplexing over that port (id-keyed promise map).
//  - Fan out unsolicited {"event":...} watch frames.
//  - Fetch + cache endpoints; dynamically register content.js on granted origins.
//  - Bridge popup RPC and content-script "wizard-armed" to the host.
//
// MV3 lifetime notes (verified against developer.chrome.com):
//  - An open chrome.runtime.connectNative port keeps the service worker alive
//    (Chrome 105+). If the host process dies the port closes and the SW may be
//    torn down once idle timers expire — so watch state is persisted in
//    chrome.storage.session and re-established on wake / reconnect.
//  - registerContentScripts persists across sessions by default
//    (persistAcrossSessions: true) — we check getRegisteredContentScripts before
//    registering to avoid duplicate-id errors after a restart.

const HOST = 'com.raven.proxkey';
// keyify can take 10-60s (IP discovery, agent calls); ceiling well above that.
const REQ_TIMEOUT_MS = 90000;
const NOTIF_ICON = 'icons/icon128.png';

// Grace period before dropping an idle port, so a burst of popup actions
// reuses one host process instead of respawning the binary per click.
const IDLE_RELEASE_MS = 10000;

let port = null;
let nextId = 1;
const pending = new Map(); // id -> { resolve, reject, timer }
let reconnectDelay = 500;
let reconnectTimer = null;
let releaseTimer = null;
let closingIntentionally = false;

// ---------------------------------------------------------------------------
// Native port management
// ---------------------------------------------------------------------------

function ensurePort() {
  if (releaseTimer) {
    clearTimeout(releaseTimer);
    releaseTimer = null;
  }
  if (port) return port;
  const p = chrome.runtime.connectNative(HOST);
  port = p;
  p.onMessage.addListener(handleHostMessage);
  p.onDisconnect.addListener(() => handleDisconnect(p));
  return p;
}

function handleHostMessage(msg) {
  if (!msg || typeof msg !== 'object') return;
  // Unsolicited event frame (no id).
  if (msg.event !== undefined && msg.id === undefined) {
    handleEvent(msg).catch((e) => console.warn('[proxkey] event handler failed', e));
    return;
  }
  const entry = pending.get(msg.id);
  if (!entry) return;
  clearTimeout(entry.timer);
  pending.delete(msg.id);
  entry.resolve(msg);
}

function handleDisconnect(p) {
  const err = chrome.runtime.lastError;
  const message = err && err.message ? err.message : 'Native host disconnected';
  if (port === p) port = null;
  for (const [, entry] of pending) {
    clearTimeout(entry.timer);
    const e = new Error(message);
    e.hostError = true;
    entry.reject(e);
  }
  pending.clear();
  if (closingIntentionally) {
    closingIntentionally = false;
    return;
  }
  // Host went away on its own — if we still have armed wizards, come back up.
  maybeReconnectForWatch();
}

// Drop the port once nothing needs it. An open native port pins the service
// worker (and therefore the host process) alive, so we must not hold it open
// when we are neither watching nor mid-request.
function schedulePortRelease() {
  if (releaseTimer) return;
  releaseTimer = setTimeout(async () => {
    releaseTimer = null;
    if (!port || pending.size > 0) return;
    const armed = await getArmed();
    if (Object.keys(armed).length > 0) return;
    // A spawn in flight also pins the port: dropping it would EOF the host's
    // stdin and abort VM creation partway through. Only a *running* spawn pins;
    // a finished (done/error) entry lingers only so the popup can show it.
    if (await hasRunningSpawn()) return;
    // A running cluster create/destroy pins the port for the same reason: its
    // long run streams events the host cannot deliver once stdin is closed.
    if (await hasRunningK8s()) return;
    // Re-checked synchronously after the await: no request can interleave here.
    if (!port || pending.size > 0) return;
    const p = port;
    port = null;
    closingIntentionally = true;
    try {
      p.disconnect();
    } catch (e) {
      closingIntentionally = false;
    }
  }, IDLE_RELEASE_MS);
}

// Low-level: send a framed request, resolve with the raw {id, ok, ...} frame.
function sendRequest(cmd, params) {
  return new Promise((resolve, reject) => {
    let p;
    try {
      p = ensurePort();
    } catch (e) {
      reject(e);
      return;
    }
    const id = nextId++;
    const timer = setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        const e = new Error('Native host timed out');
        e.hostError = true;
        reject(e);
      }
    }, REQ_TIMEOUT_MS);
    pending.set(id, { resolve, reject, timer });
    try {
      // id/cmd last: params can never clobber the protocol frame.
      p.postMessage(Object.assign({}, params || {}, { id, cmd }));
    } catch (e) {
      clearTimeout(timer);
      pending.delete(id);
      reject(e);
    }
  });
}

// High-level: unwrap {ok,data} / {ok:false,error}. Throws on host error.
async function rpc(cmd, params) {
  try {
    const frame = await sendRequest(cmd, params);
    if (frame && frame.ok) return frame.data || {};
    const e = new Error((frame && frame.error) || 'Unknown host error');
    e.hostError = true;
    throw e;
  } finally {
    schedulePortRelease();
  }
}

// ---------------------------------------------------------------------------
// Watch (wizard-armed) state — persisted so it survives SW sleep.
// storage.session key "armed" => { [endpointName]: count }
// ---------------------------------------------------------------------------

async function getArmed() {
  const { armed } = await chrome.storage.session.get('armed');
  return armed && typeof armed === 'object' ? armed : {};
}

async function setArmed(armed) {
  await chrome.storage.session.set({ armed });
}

async function armEndpoint(endpoint, vmid) {
  if (!endpoint) throw new Error('No endpoint matched for this tab');
  const armed = await getArmed();
  const was = armed[endpoint] || 0;
  armed[endpoint] = was + 1;
  await setArmed(armed);
  if (was === 0) {
    try {
      // vmid scopes the watch to the guest this wizard is creating. The host
      // bounds the watch by count and TTL regardless, so 0 is safe if the
      // wizard did not expose an ID.
      await rpc('watch-start', { endpoint, vmid: vmid > 0 ? vmid : 0 });
    } catch (e) {
      // Roll back, otherwise we'd retry a watch forever for a dead endpoint.
      const cur = await getArmed();
      if (cur[endpoint] <= 1) delete cur[endpoint];
      else cur[endpoint] -= 1;
      await setArmed(cur);
      throw e;
    }
  }
}

async function disarmEndpoint(endpoint) {
  const armed = await getArmed();
  const was = armed[endpoint] || 0;
  if (was <= 1) {
    delete armed[endpoint];
    await setArmed(armed);
    if (was >= 1) {
      try {
        await rpc('watch-stop', { endpoint });
      } catch (e) {
        console.warn('[proxkey] watch-stop failed', e);
      }
    }
  } else {
    armed[endpoint] = was - 1;
    await setArmed(armed);
  }
}

// ---------------------------------------------------------------------------
// Spawn (Create VM) state — persisted so an open popup can be closed and
// reopened mid-spawn and still see live status.
// storage.session key "spawning" => { [endpointName]: {status, message, result,
// error, name, node, ts} }. status is 'running' | 'done' | 'error'.
// ---------------------------------------------------------------------------

async function getSpawning() {
  const { spawning } = await chrome.storage.session.get('spawning');
  return spawning && typeof spawning === 'object' ? spawning : {};
}

// hasRunningSpawn reports whether any endpoint has a spawn still in progress.
// Only running spawns pin the native port alive.
async function hasRunningSpawn() {
  const spawning = await getSpawning();
  return Object.values(spawning).some((s) => s && s.status === 'running');
}

async function setSpawnState(endpoint, state) {
  const spawning = await getSpawning();
  if (state === null) delete spawning[endpoint];
  else spawning[endpoint] = state;
  await chrome.storage.session.set({ spawning });
}

// broadcast pushes a message to any open popup. There may be none (popup closed),
// in which case sendMessage rejects with "no receiving end" — expected, ignored.
function broadcast(msg) {
  try {
    chrome.runtime.sendMessage(msg, () => { void chrome.runtime.lastError; });
  } catch (e) { /* no receiver */ }
}

// ---------------------------------------------------------------------------
// K8s (Create/Destroy cluster) state — persisted so an open popup can be closed
// and reopened mid-operation and still see live status. A cluster create runs
// ~8-10 minutes; destroy a few. Mirrors the spawn state machine.
// storage.session key "k8sOp" => { [endpointName]: {op, status, message,
// cluster, result, error, ts} }. op is 'create' | 'destroy'; status is
// 'running' | 'done' | 'error'.
// ---------------------------------------------------------------------------

async function getK8s() {
  const { k8sOp } = await chrome.storage.session.get('k8sOp');
  return k8sOp && typeof k8sOp === 'object' ? k8sOp : {};
}

// hasRunningK8s reports whether any endpoint has a cluster op still in progress.
// Like a running spawn, it pins the native port alive.
async function hasRunningK8s() {
  const ops = await getK8s();
  return Object.values(ops).some((s) => s && s.status === 'running');
}

async function setK8sState(endpoint, state) {
  const ops = await getK8s();
  if (state === null) delete ops[endpoint];
  else ops[endpoint] = state;
  await chrome.storage.session.set({ k8sOp: ops });
}

function maybeReconnectForWatch() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(async () => {
    reconnectTimer = null;
    const armed = await getArmed();
    const endpoints = Object.keys(armed);
    if (endpoints.length === 0) {
      reconnectDelay = 500;
      return;
    }
    try {
      ensurePort();
      for (const endpoint of endpoints) {
        await rpc('watch-start', { endpoint });
      }
      reconnectDelay = 500; // success — reset backoff
    } catch (e) {
      console.warn('[proxkey] watch reconnect failed', e);
      reconnectDelay = Math.min(reconnectDelay * 2, 30000);
      maybeReconnectForWatch();
    }
  }, reconnectDelay);
}

// ---------------------------------------------------------------------------
// Event frames from the host
// ---------------------------------------------------------------------------

async function handleEvent(msg) {
  switch (msg.event) {
    case 'created':
      // Informational — host has spotted the new box and will keyify it.
      console.log('[proxkey] created', msg.endpoint, msg.vmid, msg.type);
      break;
    case 'keyified': {
      const alias = msg.alias || msg.name || `vmid ${msg.vmid}`;
      const extra = msg.warning ? `\n⚠ ${msg.warning}` : '';
      notify(
        'proxkey: box keyified',
        `${msg.name || alias} is ready.\nConnect with:  ssh ${alias}${extra}`
      );
      await disarmEndpoint(msg.endpoint);
      break;
    }
    case 'skipped':
      // Another guest was created while this watch was armed. Surfacing it
      // matters: it is the operator's evidence that proxkey left that guest
      // alone instead of quietly keying it.
      console.log('[proxkey] skipped vmid', msg.vmid, msg.message);
      break;
    case 'expired':
      // The host retired the watcher on its own. Clear our armed state to match,
      // otherwise the popup would keep claiming a watch is running.
      notify('proxkey: watch expired', msg.message || 'No new guest appeared in time.');
      await disarmEndpoint(msg.endpoint);
      break;
    case 'error':
      notify('proxkey: keyify failed', msg.message || 'Unknown error');
      break;
    case 'spawn-progress': {
      const prev = (await getSpawning())[msg.endpoint] || {};
      await setSpawnState(msg.endpoint, {
        status: 'running', message: msg.message || 'Working…',
        name: msg.name || prev.name, node: prev.node, ts: Date.now(),
      });
      broadcast({ type: 'spawn-event', event: 'spawn-progress', endpoint: msg.endpoint, message: msg.message });
      break;
    }
    case 'spawn-done': {
      const result = {
        vmid: msg.vmid, name: msg.name, node: msg.node,
        host: msg.host, alias: msg.alias, user: msg.user, warning: msg.warning,
      };
      await setSpawnState(msg.endpoint, { status: 'done', result, name: msg.name, node: msg.node, ts: Date.now() });
      const where = msg.host ? `\nConnect with:  ssh ${msg.alias || (msg.user + '@' + msg.host)}` : '';
      const warn = msg.warning ? `\n⚠ ${msg.warning}` : '';
      notify('proxkey: VM created', `${msg.name || ('vmid ' + msg.vmid)} (vmid ${msg.vmid}) is up.${where}${warn}`);
      broadcast({ type: 'spawn-event', event: 'spawn-done', endpoint: msg.endpoint, result });
      schedulePortRelease();
      break;
    }
    case 'spawn-error': {
      await setSpawnState(msg.endpoint, { status: 'error', error: msg.message || 'spawn failed', name: msg.name, ts: Date.now() });
      notify('proxkey: VM creation failed', msg.message || 'Unknown error');
      broadcast({ type: 'spawn-event', event: 'spawn-error', endpoint: msg.endpoint, error: msg.message });
      schedulePortRelease();
      break;
    }
    case 'k8s-progress': {
      const prev = (await getK8s())[msg.endpoint] || {};
      await setK8sState(msg.endpoint, {
        op: msg.op || prev.op || 'create', status: 'running',
        message: msg.message || 'Working…', cluster: msg.cluster || prev.cluster, ts: Date.now(),
      });
      broadcast({ type: 'k8s-event', event: 'k8s-progress', endpoint: msg.endpoint, op: msg.op, cluster: msg.cluster, message: msg.message });
      break;
    }
    case 'k8s-done': {
      if (msg.op === 'destroy') {
        const result = { cluster: msg.cluster, deleted: msg.deleted || [], warning: msg.warning };
        await setK8sState(msg.endpoint, { op: 'destroy', status: 'done', result, cluster: msg.cluster, ts: Date.now() });
        const warn = msg.warning ? `\n⚠ ${msg.warning}` : '';
        notify('proxkey: cluster destroyed', `${msg.cluster} — ${result.deleted.length} VM(s) removed.${warn}`);
        broadcast({ type: 'k8s-event', event: 'k8s-done', endpoint: msg.endpoint, op: 'destroy', result });
      } else {
        const result = {
          cluster: msg.cluster, context: msg.context, node1_ip: msg.node1_ip,
          nodes: msg.nodes || [], addons: msg.addons || [], warning: msg.warning,
          config_merged: msg.config_merged !== false,
        };
        await setK8sState(msg.endpoint, { op: 'create', status: 'done', result, cluster: msg.cluster, ts: Date.now() });
        const warn = msg.warning ? `\n⚠ ${msg.warning}` : '';
        notify('proxkey: cluster created', `${msg.cluster} — ${result.nodes.length} node(s) up.\nkubectl --context ${msg.context} get nodes${warn}`);
        broadcast({ type: 'k8s-event', event: 'k8s-done', endpoint: msg.endpoint, op: 'create', result });
      }
      schedulePortRelease();
      break;
    }
    case 'k8s-error': {
      const op = msg.op || 'create';
      await setK8sState(msg.endpoint, { op, status: 'error', error: msg.message || 'operation failed', cluster: msg.cluster, ts: Date.now() });
      notify(op === 'destroy' ? 'proxkey: cluster destroy failed' : 'proxkey: cluster creation failed', msg.message || 'Unknown error');
      broadcast({ type: 'k8s-event', event: 'k8s-error', endpoint: msg.endpoint, op, error: msg.message });
      schedulePortRelease();
      break;
    }
    default:
      console.log('[proxkey] unknown event', msg);
  }
}

function notify(title, message) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: NOTIF_ICON,
    title,
    message,
    priority: 1,
  }, () => {
    if (chrome.runtime.lastError) {
      console.warn('[proxkey] notification failed', chrome.runtime.lastError.message);
    }
  });
}

// ---------------------------------------------------------------------------
// Endpoints + content-script registration
// ---------------------------------------------------------------------------

function apiUrlToMatch(apiUrl) {
  try {
    const u = new URL(apiUrl);
    return `${u.protocol}//${u.host}/*`;
  } catch (e) {
    return null;
  }
}

function csIdForMatch(match) {
  return 'proxkey-cs-' + match.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '');
}

function hasOriginPermission(origin) {
  return new Promise((resolve) => {
    chrome.permissions.contains({ origins: [origin] }, (granted) => {
      if (chrome.runtime.lastError) {
        resolve(false);
        return;
      }
      resolve(!!granted);
    });
  });
}

function getRegisteredIds() {
  return new Promise((resolve) => {
    chrome.scripting.getRegisteredContentScripts((scripts) => {
      if (chrome.runtime.lastError) {
        resolve(new Set());
        return;
      }
      resolve(new Set((scripts || []).map((s) => s.id)));
    });
  });
}

// isConfiguredEndpointMatch reports whether a match pattern corresponds to an
// origin the native host actually told us about. The extension declares broad
// optional_host_permissions because Proxmox lives on arbitrary private
// hostnames, so this check is what keeps that breadth from becoming "inject our
// content script anywhere": the set of injectable origins is bounded by the
// endpoints in the operator's own config file, not by whatever a caller asks for.
async function isConfiguredEndpointMatch(match) {
  const endpoints = await getStoredEndpoints();
  return endpoints.some((ep) => apiUrlToMatch(ep.api_url) === match);
}

async function registerContentScriptForMatch(match) {
  if (!match) throw new Error('Invalid match pattern');
  if (!(await isConfiguredEndpointMatch(match))) {
    throw new Error('Refusing to inject into ' + match + ': not a configured proxkey endpoint');
  }
  const origin = match; // "<proto>//<host>/*" doubles as the permission origin
  const granted = await hasOriginPermission(origin);
  if (!granted) throw new Error('Host permission not granted for ' + match);
  const id = csIdForMatch(match);
  const existing = await getRegisteredIds();
  if (existing.has(id)) return { id, alreadyRegistered: true };
  await new Promise((resolve, reject) => {
    chrome.scripting.registerContentScripts([{
      id,
      matches: [match],
      js: ['content.js'],
      runAt: 'document_idle',
      allFrames: false,
      persistAcrossSessions: true,
    }], () => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve();
    });
  });
  return { id, alreadyRegistered: false };
}

async function unregisterContentScriptForMatch(match) {
  const id = csIdForMatch(match);
  const existing = await getRegisteredIds();
  if (!existing.has(id)) return;
  await new Promise((resolve) => {
    chrome.scripting.unregisterContentScripts({ ids: [id] }, () => {
      if (chrome.runtime.lastError) {
        console.warn('[proxkey] unregister failed', chrome.runtime.lastError.message);
      }
      resolve();
    });
  });
}

async function registerAllGrantedContentScripts(endpoints) {
  for (const ep of endpoints || []) {
    const match = apiUrlToMatch(ep.api_url);
    if (!match) continue;
    try {
      const granted = await hasOriginPermission(match);
      if (granted) await registerContentScriptForMatch(match);
    } catch (e) {
      console.warn('[proxkey] register content script failed for', ep.name, e);
    }
  }
}

async function refreshEndpoints() {
  const data = await rpc('endpoints', {});
  const endpoints = (data && data.endpoints) || [];
  await chrome.storage.local.set({ endpoints });
  await registerAllGrantedContentScripts(endpoints);
  return endpoints;
}

async function getStoredEndpoints() {
  const { endpoints } = await chrome.storage.local.get('endpoints');
  return Array.isArray(endpoints) ? endpoints : [];
}

// Map a tab/page URL to an endpoint name by comparing origins.
async function originToEndpointName(url) {
  if (!url) return null;
  let origin;
  try {
    origin = new URL(url).origin;
  } catch (e) {
    return null;
  }
  const endpoints = await getStoredEndpoints();
  for (const ep of endpoints) {
    try {
      if (new URL(ep.api_url).origin === origin) return ep.name;
    } catch (e) { /* skip malformed */ }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Runtime messaging (popup + content script)
// ---------------------------------------------------------------------------

async function handleRuntimeMessage(msg, sender) {
  switch (msg && msg.type) {
    case 'rpc': {
      const data = await rpc(msg.cmd, msg.params || {});
      return { ok: true, data };
    }
    case 'refresh-endpoints': {
      const endpoints = await refreshEndpoints();
      return { ok: true, data: { endpoints } };
    }
    case 'get-endpoints': {
      // Cheap: return cache; caller may follow with refresh-endpoints.
      const endpoints = await getStoredEndpoints();
      return { ok: true, data: { endpoints } };
    }
    case 'register-origin': {
      const res = await registerContentScriptForMatch(msg.match);
      return { ok: true, data: res };
    }
    case 'unregister-origin': {
      await unregisterContentScriptForMatch(msg.match);
      return { ok: true };
    }
    case 'origin-status': {
      const url = msg.url;
      let match = null;
      try {
        const u = new URL(url);
        match = `${u.protocol}//${u.host}/*`;
      } catch (e) { /* ignore */ }
      const endpoint = await originToEndpointName(url);
      const registered = match ? (await getRegisteredIds()).has(csIdForMatch(match)) : false;
      const granted = match ? await hasOriginPermission(match) : false;
      return { ok: true, data: { endpoint, registered, granted, match } };
    }
    case 'spawn': {
      const params = msg.params || {};
      const endpoint = params.endpoint;
      if (!endpoint) return { ok: false, error: 'No endpoint selected' };
      if (await hasRunningK8s()) {
        return { ok: false, error: 'A cluster operation is already running; wait for it to finish.' };
      }
      // Record the pin BEFORE the ack returns, so the idle-release timer that
      // schedulePortRelease() arms after this rpc cannot drop the port out from
      // under the in-flight spawn.
      await setSpawnState(endpoint, {
        status: 'running', message: 'Starting…',
        name: params.name, node: params.node, ts: Date.now(),
      });
      try {
        const data = await rpc('spawn', params);
        return { ok: true, data };
      } catch (e) {
        await setSpawnState(endpoint, null);
        throw e;
      }
    }
    case 'get-spawn-state': {
      const spawning = await getSpawning();
      return { ok: true, data: { spawning } };
    }
    case 'clear-spawn-state': {
      // The popup acknowledges a finished (done/error) spawn so it stops showing.
      // Only clears terminal states; a running spawn is left pinned.
      const endpoint = msg.endpoint;
      const spawning = await getSpawning();
      const cur = endpoint ? spawning[endpoint] : null;
      if (cur && cur.status !== 'running') {
        await setSpawnState(endpoint, null);
        schedulePortRelease();
      }
      return { ok: true };
    }
    case 'k8s-create': {
      const params = msg.params || {};
      const endpoint = params.endpoint;
      if (!endpoint) return { ok: false, error: 'No endpoint selected' };
      if (await hasRunningSpawn() || await hasRunningK8s()) {
        return { ok: false, error: 'Another VM or cluster operation is already running; wait for it to finish.' };
      }
      // Pin BEFORE the ack returns, mirroring spawn, so schedulePortRelease()
      // after this rpc cannot drop the port out from under the in-flight create.
      await setK8sState(endpoint, {
        op: 'create', status: 'running', message: 'Starting…', cluster: params.cluster, ts: Date.now(),
      });
      try {
        const data = await rpc('k8sCreate', params);
        return { ok: true, data };
      } catch (e) {
        await setK8sState(endpoint, null);
        throw e;
      }
    }
    case 'k8s-destroy': {
      const params = msg.params || {};
      const endpoint = params.endpoint;
      if (!endpoint) return { ok: false, error: 'No endpoint selected' };
      if (await hasRunningSpawn() || await hasRunningK8s()) {
        return { ok: false, error: 'Another VM or cluster operation is already running; wait for it to finish.' };
      }
      await setK8sState(endpoint, {
        op: 'destroy', status: 'running', message: 'Starting…', cluster: params.cluster, ts: Date.now(),
      });
      try {
        const data = await rpc('k8sDestroy', params);
        return { ok: true, data };
      } catch (e) {
        await setK8sState(endpoint, null);
        throw e;
      }
    }
    case 'k8s-list': {
      const data = await rpc('k8sList', { endpoint: msg.endpoint });
      return { ok: true, data };
    }
    case 'get-k8s-state': {
      const k8sOp = await getK8s();
      return { ok: true, data: { k8sOp } };
    }
    case 'clear-k8s-state': {
      // The popup acknowledges a finished (done/error) op so it stops showing.
      // Only clears terminal states; a running op is left pinned.
      const endpoint = msg.endpoint;
      const ops = await getK8s();
      const cur = endpoint ? ops[endpoint] : null;
      if (cur && cur.status !== 'running') {
        await setK8sState(endpoint, null);
        schedulePortRelease();
      }
      return { ok: true };
    }
    case 'wizard-armed': {
      // Never take the endpoint from the message: a content script runs in a
      // page we do not control, so the endpoint is derived from the sender's
      // own origin instead of anything the message claims.
      const endpoint = await originToEndpointName(
        sender && (sender.url || (sender.tab && sender.tab.url)));
      await armEndpoint(endpoint, Number(msg.vmid) || 0);
      return { ok: true, data: { endpoint } };
    }
    default:
      return { ok: false, error: 'Unknown message type' };
  }
}

// Messages arriving from a content script are treated as less trusted than
// messages from the popup.
//
// Content scripts run inside the Proxmox web UI. They are isolated from page
// JavaScript, so a hostile page cannot call chrome.runtime directly — but the
// gap between "cannot today" and "must not" is exactly where extension
// vulnerabilities live. A content script only ever needs to say "the wizard was
// armed"; it has no business invoking arbitrary native-host commands or
// registering itself on new origins. So it is allowed precisely that one
// message and nothing else.
const CONTENT_SCRIPT_ALLOWED = new Set(['wizard-armed']);

function isFromContentScript(sender) {
  return !!(sender && sender.tab);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Reject anything not originating from this extension outright.
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: 'Unauthorized sender' });
    return false;
  }
  if (isFromContentScript(sender) && !CONTENT_SCRIPT_ALLOWED.has(msg && msg.type)) {
    console.warn('[proxkey] refused content-script message', msg && msg.type);
    sendResponse({ ok: false, error: 'Not permitted from a content script' });
    return false;
  }
  handleRuntimeMessage(msg, sender)
    .then(sendResponse)
    .catch((e) => sendResponse({ ok: false, error: e.message, hostError: !!e.hostError }));
  return true; // async response
});

// ---------------------------------------------------------------------------
// Lifecycle: prime endpoints on startup/install; resume watching on wake.
// ---------------------------------------------------------------------------

// Full prime: only on browser startup / install-update. Touches the host, so
// it opens a port — schedulePortRelease() inside rpc() closes it again once idle.
async function primeOnStartup() {
  try {
    await refreshEndpoints();
  } catch (e) {
    // Host may be missing; popup surfaces install guidance. Fall back to cache.
    console.warn('[proxkey] endpoint prime failed', e);
    const cached = await getStoredEndpoints();
    await registerAllGrantedContentScripts(cached);
  }
  await resumeWatchIfArmed();
}

// Cheap: runs on every service-worker wake. Deliberately does NOT contact the
// host unless a wizard is actually armed — otherwise every wake would spawn the
// native binary and the open port would pin the worker alive indefinitely.
async function resumeWatchIfArmed() {
  const armed = await getArmed();
  if (Object.keys(armed).length > 0) maybeReconnectForWatch();
}

chrome.runtime.onStartup.addListener(() => { primeOnStartup(); });
chrome.runtime.onInstalled.addListener(() => { primeOnStartup(); });

resumeWatchIfArmed();
