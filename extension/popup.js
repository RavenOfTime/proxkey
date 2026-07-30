// proxkey — popup UI. All host traffic is proxied through the background
// service worker so there is exactly one native-messaging port per browser.
'use strict';

const $ = (id) => document.getElementById(id);

const els = {
  refresh: $('refresh'),
  error: $('error'),
  errorText: $('error-text'),
  errorDismiss: $('error-dismiss'),
  enableWrap: $('enable-wizard'),
  enableBtn: $('enable-btn'),
  endpoint: $('endpoint'),
  table: $('boxes'),
  tbody: $('boxes-body'),
  empty: $('empty'),
  loading: $('loading'),
  status: $('status'),
  // Create VM
  newvm: $('newvm'),
  createPanel: $('create-panel'),
  createForm: $('create-form'),
  vmNode: $('vm-node'),
  vmName: $('vm-name'),
  vmOs: $('vm-os'),
  vmCores: $('vm-cores'),
  vmMem: $('vm-mem'),
  vmDisk: $('vm-disk'),
  vmNet: $('vm-net'),
  vmNetHint: $('vm-net-hint'),
  vmCreate: $('vm-create'),
  vmClose: $('vm-close'),
  createProgress: $('create-progress'),
  progressSpinner: $('progress-spinner'),
  progressTitle: $('progress-title'),
  progressMsg: $('progress-msg'),
  progressResult: $('progress-result'),
  progressDismiss: $('progress-dismiss'),
  // Create K8s cluster
  newk8s: $('newk8s'),
  k8sPanel: $('k8s-panel'),
  k8sForm: $('k8s-form'),
  k8sNode: $('k8s-node'),
  k8sName: $('k8s-name'),
  k8sNodes: $('k8s-nodes'),
  k8sOs: $('k8s-os'),
  k8sCores: $('k8s-cores'),
  k8sMem: $('k8s-mem'),
  k8sDisk: $('k8s-disk'),
  k8sAddons: $('k8s-addons'),
  k8sNet: $('k8s-net'),
  k8sNetHint: $('k8s-net-hint'),
  k8sCreate: $('k8s-create'),
  k8sClose: $('k8s-close'),
  k8sRefreshClusters: $('k8s-refresh-clusters'),
  k8sClusters: $('k8s-clusters'),
  k8sProgress: $('k8s-progress'),
  k8sSpinner: $('k8s-spinner'),
  k8sProgressTitle: $('k8s-progress-title'),
  k8sProgressMsg: $('k8s-progress-msg'),
  k8sProgressResult: $('k8s-progress-result'),
  k8sProgressDismiss: $('k8s-progress-dismiss'),
};

// Proxmox guest name = RFC-1123 DNS label. Mirrors app.ValidGuestName host-side.
const VM_NAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;

// Cluster name = a stricter, lowercase-only DNS-label-ish shape. Mirrors
// app.ValidateClusterName host-side (it becomes a VM prefix and a kube context).
const CLUSTER_NAME_RE = /^[a-z0-9][a-z0-9-]*$/;

let pendingMatch = null; // match pattern for the "enable on this site" flow

// --- messaging helpers ------------------------------------------------------

function bg(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(resp || { ok: false, error: 'No response from background' });
    });
  });
}

// Convenience: run a host command, returning data or throwing.
async function host(cmd, params) {
  const resp = await bg({ type: 'rpc', cmd, params: params || {} });
  if (resp && resp.ok) return resp.data || {};
  const e = new Error((resp && resp.error) || 'Unknown error');
  e.hostError = !!(resp && resp.hostError);
  throw e;
}

// --- error surface ----------------------------------------------------------

function looksLikeHostMissing(message) {
  const m = (message || '').toLowerCase();
  return m.includes('native messaging host') || m.includes('host not found')
    || m.includes('not found') || m.includes('forbidden');
}

function showError(err) {
  const message = err && err.message ? err.message : String(err);
  if (looksLikeHostMissing(message)) {
    els.errorText.textContent =
      `Can't reach the proxkey native host (${message}). Run scripts/install.sh with this extension's ID to register it, then reload.`;
  } else {
    els.errorText.textContent = message;
  }
  els.error.hidden = false;
}

function clearError() {
  els.error.hidden = true;
  els.errorText.textContent = '';
}

function setStatus(text) {
  els.status.textContent = text || '—';
}

// --- endpoints --------------------------------------------------------------

async function loadEndpoints({ force } = {}) {
  els.refresh.classList.add('spin');
  try {
    const resp = force
      ? await bg({ type: 'refresh-endpoints' })
      : await bg({ type: 'get-endpoints' });
    if (!resp.ok) throw Object.assign(new Error(resp.error), { hostError: resp.hostError });
    let endpoints = (resp.data && resp.data.endpoints) || [];
    if (!force && endpoints.length === 0) {
      // Cold cache — go ask the host.
      const fresh = await bg({ type: 'refresh-endpoints' });
      if (!fresh.ok) throw Object.assign(new Error(fresh.error), { hostError: fresh.hostError });
      endpoints = (fresh.data && fresh.data.endpoints) || [];
    }
    renderEndpoints(endpoints);
    return endpoints;
  } finally {
    els.refresh.classList.remove('spin');
  }
}

function renderEndpoints(endpoints) {
  const previous = els.endpoint.value;
  els.endpoint.textContent = '';
  for (const ep of endpoints) {
    const opt = document.createElement('option');
    opt.value = ep.name;
    opt.textContent = ep.name;
    els.endpoint.appendChild(opt);
  }
  if (endpoints.length === 0) {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = 'No endpoints configured';
    els.endpoint.appendChild(opt);
    els.endpoint.disabled = true;
  } else {
    els.endpoint.disabled = false;
    if (previous && endpoints.some((e) => e.name === previous)) els.endpoint.value = previous;
  }
}

async function restoreLastEndpoint() {
  const { lastEndpoint } = await chrome.storage.local.get('lastEndpoint');
  if (lastEndpoint) {
    const has = Array.from(els.endpoint.options).some((o) => o.value === lastEndpoint);
    if (has) els.endpoint.value = lastEndpoint;
  }
}

// --- boxes ------------------------------------------------------------------

function showList(state) {
  els.table.hidden = state !== 'table';
  els.empty.hidden = state !== 'empty';
  els.loading.hidden = state !== 'loading';
}

async function loadBoxes() {
  const endpoint = els.endpoint.value;
  if (!endpoint) {
    showList('empty');
    return;
  }
  showList('loading');
  try {
    // Cheap and purely local on the host side (config + the Nebula CA
    // directory), and cached after the first call — so a guest's stable overlay
    // address can be labelled without asking the guest anything.
    await loadNetInfo();
    const data = await host('list', { endpoint });
    const boxes = (data && data.boxes) || [];
    renderBoxes(boxes, endpoint);
    setStatus(`${boxes.length} box${boxes.length === 1 ? '' : 'es'} on ${endpoint}`);
  } catch (e) {
    showList('empty');
    els.empty.textContent = 'Could not list boxes.';
    showError(e);
    setStatus('error');
  }
}

// Only one row's action panel is expanded at a time. Tracking it lets a fresh
// open collapse the previous one, and a list refresh clear the reference.
let openDetail = null; // { detailTr, kebab }

function closeOpenDetail() {
  if (!openDetail) return;
  openDetail.detailTr.remove();
  openDetail.kebab.classList.remove('active');
  openDetail = null;
}

function renderBoxes(boxes, endpoint) {
  closeOpenDetail();
  els.tbody.textContent = '';
  if (!boxes.length) {
    els.empty.textContent = 'No boxes.';
    showList('empty');
    return;
  }
  for (const box of boxes) {
    els.tbody.appendChild(buildRow(box, endpoint));
  }
  showList('table');
}

function buildRow(box, endpoint) {
  const tr = document.createElement('tr');

  // name (+ ssh alias line once known)
  const tdName = document.createElement('td');
  const nameCell = document.createElement('div');
  nameCell.className = 'name-cell';
  const nm = document.createElement('span');
  nm.className = 'nm';
  nm.textContent = box.name || `(vmid ${box.vmid})`;
  nm.title = `${box.name || ''} on node ${box.node || '?'}`;
  const ssh = document.createElement('span');
  ssh.className = 'ssh';
  ssh.hidden = true;
  nameCell.appendChild(nm);
  nameCell.appendChild(ssh);
  tdName.appendChild(nameCell);

  // vmid
  const tdId = document.createElement('td');
  tdId.textContent = box.vmid;

  // type badge
  const tdType = document.createElement('td');
  const badge = document.createElement('span');
  const isVm = box.type === 'qemu';
  badge.className = 'badge ' + (isVm ? 'vm' : 'ct');
  badge.textContent = isVm ? 'VM' : 'CT';
  tdType.appendChild(badge);

  // status dot + keyified check
  const tdStatus = document.createElement('td');
  const statusCell = document.createElement('div');
  statusCell.className = 'status-cell';
  const dot = document.createElement('span');
  const s = (box.status || '').toLowerCase();
  dot.className = 'dot ' + (s === 'running' ? 'running' : s === 'stopped' ? 'stopped' : 'other');
  dot.title = box.status || 'unknown';
  const check = document.createElement('span');
  check.className = 'keyified-check';
  check.textContent = box.keyified ? '🔑' : '';
  check.title = box.keyified ? 'Key installed' : '';
  statusCell.appendChild(dot);
  statusCell.appendChild(check);
  tdStatus.appendChild(statusCell);

  // actions: a single kebab that expands an inline panel below the row. All row
  // actions live in that panel, so the table itself stays one compact column
  // wide however long the guest name is — the fix for the clipped action buttons.
  const tdActions = document.createElement('td');
  tdActions.className = 'actions';
  const kebab = document.createElement('button');
  kebab.className = 'icon-btn kebab-btn';
  kebab.textContent = '⋮';
  kebab.title = 'Actions';
  kebab.setAttribute('aria-label', 'Actions');
  tdActions.appendChild(kebab);

  const state = { keyified: !!box.keyified };

  kebab.addEventListener('click', () => {
    if (openDetail && openDetail.kebab === kebab) {
      closeOpenDetail();
      return;
    }
    closeOpenDetail();
    const detailTr = buildDetailRow(box, endpoint, state, { ssh, check });
    tr.after(detailTr);
    kebab.classList.add('active');
    openDetail = { detailTr, kebab };
  });

  tr.appendChild(tdName);
  tr.appendChild(tdId);
  tr.appendChild(tdType);
  tr.appendChild(tdStatus);
  tr.appendChild(tdActions);
  return tr;
}

// buildDetailRow returns the expandable <tr> holding every action for one guest:
// keyify/revoke plus the lifecycle quick-actions (start, restart, shutdown,
// delete). Power actions are gated by the row's known status; delete is gated by
// a typed-name confirmation, the same pattern the k8s destroy flow uses.
function buildDetailRow(box, endpoint, state, main) {
  const detailTr = document.createElement('tr');
  detailTr.className = 'detail-row';
  const td = document.createElement('td');
  td.colSpan = 5;
  detailTr.appendChild(td);

  const panel = document.createElement('div');
  panel.className = 'row-actions';
  td.appendChild(panel);

  const label = box.name || box.vmid;
  // The overlay address, when the Nebula CA directory holds a certificate for
  // this guest's name. It is the address that does NOT change, so it is worth
  // showing beside the actions rather than making the operator go and look.
  const overlayIP = (netInfo.overlayIPs || {})[box.name];
  const running = (box.status || '').toLowerCase() === 'running';
  const stopped = (box.status || '').toLowerCase() === 'stopped';

  // keyify / revoke
  const keyBtn = document.createElement('button');
  keyBtn.className = 'btn btn-small';
  const revokeBtn = document.createElement('button');
  revokeBtn.className = 'btn btn-small btn-ghost';
  revokeBtn.textContent = 'Revoke';

  // lifecycle
  const startBtn = document.createElement('button');
  startBtn.className = 'btn btn-small btn-ghost';
  startBtn.textContent = 'Start';
  startBtn.hidden = !stopped;
  const restartBtn = document.createElement('button');
  restartBtn.className = 'btn btn-small btn-ghost';
  restartBtn.textContent = 'Restart';
  restartBtn.hidden = !running;
  const shutdownBtn = document.createElement('button');
  shutdownBtn.className = 'btn btn-small btn-ghost';
  shutdownBtn.textContent = 'Shutdown';
  shutdownBtn.hidden = !running;
  const deleteBtn = document.createElement('button');
  deleteBtn.className = 'btn btn-small btn-danger-ghost';
  deleteBtn.textContent = 'Delete';

  panel.appendChild(keyBtn);
  panel.appendChild(revokeBtn);
  panel.appendChild(startBtn);
  panel.appendChild(restartBtn);
  panel.appendChild(shutdownBtn);
  panel.appendChild(deleteBtn);

  if (overlayIP) {
    const badge = document.createElement('span');
    badge.className = 'overlay-ip';
    badge.textContent = `overlay ${overlayIP}`;
    badge.title = 'Stable Nebula overlay address (from the CA directory)';
    panel.appendChild(badge);
  }

  const buttons = [keyBtn, revokeBtn, startBtn, restartBtn, shutdownBtn, deleteBtn];
  function setBusy(busy) {
    for (const b of buttons) b.disabled = busy;
  }

  function paint() {
    main.check.textContent = state.keyified ? '🔑' : '';
    main.check.title = state.keyified ? 'Key installed' : '';
    revokeBtn.hidden = !state.keyified;
    keyBtn.textContent = state.keyified ? 'Re-key' : 'Keyify';
  }
  paint();

  function showAlias(alias) {
    if (!alias) return;
    main.ssh.hidden = false;
    main.ssh.textContent = `ssh ${alias}`;
    main.ssh.title = 'Click to copy';
    main.ssh.onclick = () => {
      navigator.clipboard.writeText(`ssh ${alias}`).then(
        () => setStatus(`Copied: ssh ${alias}`),
        () => setStatus('Copy failed')
      );
    };
  }

  keyBtn.addEventListener('click', async () => {
    clearError();
    setBusy(true);
    keyBtn.classList.add('busy');
    setStatus(`Keyifying ${label}… (can take up to a minute)`);
    try {
      const data = await host('keyify', { endpoint, vmid: box.vmid });
      state.keyified = true;
      paint();
      showAlias(data && data.alias);
      setStatus(data && data.alias ? `Ready: ssh ${data.alias}` : 'Keyified');
    } catch (e) {
      showError(e);
      setStatus('keyify failed');
    } finally {
      keyBtn.classList.remove('busy');
      setBusy(false);
    }
  });

  revokeBtn.addEventListener('click', async () => {
    clearError();
    setBusy(true);
    revokeBtn.classList.add('busy');
    setStatus(`Revoking ${label}…`);
    try {
      await host('revoke', { endpoint, vmid: box.vmid });
      state.keyified = false;
      paint();
      main.ssh.hidden = true;
      setStatus('Revoked');
    } catch (e) {
      showError(e);
      setStatus('revoke failed');
    } finally {
      revokeBtn.classList.remove('busy');
      setBusy(false);
    }
  });

  // runLifecycle drives a start/restart/shutdown action, then refreshes the list
  // so the row reflects its new status (which also collapses this panel).
  async function runLifecycle(action, verb, btn) {
    clearError();
    setBusy(true);
    btn.classList.add('busy');
    setStatus(`${verb} ${label}…`);
    try {
      await host('guestAction', { endpoint, vmid: box.vmid, action });
      setStatus(`${label}: ${verb.toLowerCase()} done`);
      await loadBoxes();
    } catch (e) {
      btn.classList.remove('busy');
      setBusy(false);
      showError(e);
      setStatus(`${action} failed`);
    }
  }

  startBtn.addEventListener('click', () => runLifecycle('start', 'Starting', startBtn));
  restartBtn.addEventListener('click', () => runLifecycle('reboot', 'Restarting', restartBtn));
  shutdownBtn.addEventListener('click', () => runLifecycle('shutdown', 'Shutting down', shutdownBtn));

  deleteBtn.addEventListener('click', () => {
    td.replaceChild(buildDeleteConfirm(box, endpoint, panel, td, label), panel);
  });

  return detailTr;
}

// buildDeleteConfirm swaps the action panel for a typed-name confirmation: the
// operator must type the exact guest name before Delete enables. The host
// enforces the same gate (it refuses a delete whose "confirm" != the guest's
// real name), so this is the visible half of a double confirmation for an
// irreversible destroy.
function buildDeleteConfirm(box, endpoint, panel, td, label) {
  const name = box.name || String(box.vmid);
  const box_ = document.createElement('div');
  box_.className = 'row-confirm';

  const warn = document.createElement('span');
  warn.className = 'warn';
  warn.textContent =
    `Permanently delete ${name} (vmid ${box.vmid})? This stops it, destroys the ` +
    `guest and its disks, and removes its ssh config block. Type "${name}" to confirm.`;
  box_.appendChild(warn);

  const input = document.createElement('input');
  input.type = 'text';
  input.placeholder = name;
  input.autocomplete = 'off';
  input.spellcheck = false;
  box_.appendChild(input);

  const actions = document.createElement('div');
  actions.className = 'row-confirm-actions';
  const confirmBtn = document.createElement('button');
  confirmBtn.className = 'btn btn-small btn-danger';
  confirmBtn.textContent = 'Delete';
  confirmBtn.disabled = true;
  const cancelBtn = document.createElement('button');
  cancelBtn.className = 'btn btn-small btn-ghost';
  cancelBtn.textContent = 'Cancel';
  actions.appendChild(confirmBtn);
  actions.appendChild(cancelBtn);
  box_.appendChild(actions);

  input.addEventListener('input', () => {
    confirmBtn.disabled = input.value.trim() !== name;
  });
  cancelBtn.addEventListener('click', () => {
    td.replaceChild(panel, box_);
  });
  confirmBtn.addEventListener('click', async () => {
    if (input.value.trim() !== name) return;
    clearError();
    confirmBtn.disabled = true;
    cancelBtn.disabled = true;
    input.disabled = true;
    confirmBtn.classList.add('busy');
    setStatus(`Deleting ${label}…`);
    try {
      await host('guestAction', { endpoint, vmid: box.vmid, action: 'delete', confirm: name });
      setStatus(`Deleted ${label}`);
      await loadBoxes();
    } catch (e) {
      confirmBtn.classList.remove('busy');
      confirmBtn.disabled = false;
      cancelBtn.disabled = false;
      input.disabled = false;
      showError(e);
      setStatus('delete failed');
    }
  });
  input.focus();
  return box_;
}

// --- "enable wizard integration on this site" -------------------------------

function getCurrentTab() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (chrome.runtime.lastError) {
        resolve(null);
        return;
      }
      resolve(tabs && tabs[0] ? tabs[0] : null);
    });
  });
}

async function updateEnableAffordance() {
  const tab = await getCurrentTab();
  if (!tab || !tab.url) return;
  let u;
  try {
    u = new URL(tab.url);
  } catch (e) {
    return;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return;

  const resp = await bg({ type: 'origin-status', url: tab.url });
  const info = (resp && resp.ok && resp.data) || {};
  // Heuristic: known endpoint origin, or the classic Proxmox port.
  const looksProxmox = !!info.endpoint || u.port === '8006';
  if (!looksProxmox || info.registered) {
    els.enableWrap.hidden = true;
    return;
  }
  pendingMatch = info.match || `${u.protocol}//${u.host}/*`;
  els.enableWrap.hidden = false;
}

// permissions.request must run inside the user gesture — no awaits before it.
els.enableBtn.addEventListener('click', () => {
  if (!pendingMatch) return;
  chrome.permissions.request({ origins: [pendingMatch] }, (granted) => {
    if (chrome.runtime.lastError) {
      showError(new Error(chrome.runtime.lastError.message));
      return;
    }
    if (!granted) {
      setStatus('Permission denied');
      return;
    }
    bg({ type: 'register-origin', match: pendingMatch }).then((resp) => {
      if (!resp.ok) {
        showError(new Error(resp.error));
        return;
      }
      els.enableWrap.hidden = true;
      setStatus('Wizard integration enabled — reload the Proxmox tab');
    });
  });
});

// --- create VM --------------------------------------------------------------

let nodesLoadedFor = null; // endpoint the node dropdown was last filled for

function panelOpen() {
  return !els.createPanel.hidden;
}

function showCreateForm() {
  els.createForm.hidden = false;
  els.createProgress.hidden = true;
}

function showCreateProgress() {
  els.createForm.hidden = true;
  els.createProgress.hidden = false;
}

async function openCreatePanel() {
  closeK8sPanel(); // one create surface at a time
  els.createPanel.hidden = false;
  els.newvm.classList.add('active');
  // If a spawn for this endpoint is already in flight or just finished, show it;
  // otherwise present the form and (re)load nodes.
  const restored = await restoreSpawnState();
  if (!restored) {
    showCreateForm();
    await loadNetInfo();
    fillNetSelect(els.vmNet, els.vmNetHint);
    await loadNodes();
  }
}

function closeCreatePanel() {
  els.createPanel.hidden = true;
  els.newvm.classList.remove('active');
}

async function loadNodes(force) {
  const endpoint = els.endpoint.value;
  if (!endpoint) return;
  if (!force && nodesLoadedFor === endpoint && els.vmNode.options.length) return;
  const prev = els.vmNode.value;
  els.vmNode.textContent = '';
  const loading = document.createElement('option');
  loading.value = '';
  loading.textContent = 'Loading nodes…';
  els.vmNode.appendChild(loading);
  els.vmNode.disabled = true;
  els.vmCreate.disabled = true;
  try {
    const data = await host('nodes', { endpoint });
    const nodes = (data && data.nodes) || [];
    els.vmNode.textContent = '';
    if (!nodes.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No nodes';
      els.vmNode.appendChild(opt);
      return;
    }
    for (const n of nodes) {
      const opt = document.createElement('option');
      opt.value = n;
      opt.textContent = n;
      els.vmNode.appendChild(opt);
    }
    if (prev && nodes.includes(prev)) els.vmNode.value = prev;
    els.vmNode.disabled = false;
    els.vmCreate.disabled = false;
    nodesLoadedFor = endpoint;
  } catch (e) {
    els.vmNode.textContent = '';
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = 'Could not list nodes';
    els.vmNode.appendChild(opt);
    showError(e);
  }
}

function validName() {
  const name = els.vmName.value.trim();
  const ok = VM_NAME_RE.test(name);
  els.vmName.classList.toggle('invalid', name.length > 0 && !ok);
  return ok ? name : null;
}

function intField(el, def) {
  const n = parseInt(el.value, 10);
  return Number.isFinite(n) && n > 0 ? n : def;
}

function renderProgressResult(result) {
  els.progressSpinner.hidden = true;
  els.progressTitle.textContent = 'VM created';
  els.progressMsg.textContent =
    `${result.name} — vmid ${result.vmid} on ${result.node}`;
  els.progressResult.hidden = false;
  els.progressResult.classList.remove('error');
  els.progressResult.textContent = '';

  if (result.host) {
    const line = document.createElement('span');
    line.className = 'ssh';
    const sshCmd = `ssh ${result.alias || (result.user + '@' + result.host)}`;
    line.textContent = sshCmd;
    line.title = 'Click to copy';
    line.addEventListener('click', () => {
      navigator.clipboard.writeText(sshCmd).then(
        () => setStatus(`Copied: ${sshCmd}`),
        () => setStatus('Copy failed')
      );
    });
    els.progressResult.appendChild(line);
    const at = document.createElement('span');
    at.textContent = result.overlay_ip
      ? `overlay ${result.overlay_ip} · IP ${result.host} · user ${result.user}`
      : `IP ${result.host} · user ${result.user}`;
    els.progressResult.appendChild(at);
  } else {
    const span = document.createElement('span');
    span.textContent = 'IP not known yet — check the box list once it finishes booting.';
    els.progressResult.appendChild(span);
  }
  if (result.warning) {
    const w = document.createElement('span');
    w.className = 'warn';
    w.textContent = `⚠ ${result.warning}`;
    els.progressResult.appendChild(w);
  }
  els.progressDismiss.hidden = false;
}

function renderProgressError(message) {
  els.progressSpinner.hidden = true;
  els.progressTitle.textContent = 'VM creation failed';
  els.progressMsg.textContent = '';
  els.progressResult.hidden = false;
  els.progressResult.classList.add('error');
  els.progressResult.textContent = message || 'Unknown error';
  els.progressDismiss.hidden = false;
}

function renderProgressRunning(message) {
  els.progressSpinner.hidden = false;
  els.progressTitle.textContent = 'Creating VM…';
  els.progressMsg.textContent = message || 'Working…';
  els.progressResult.hidden = true;
  els.progressResult.textContent = '';
  els.progressDismiss.hidden = true;
}

// restoreSpawnState reflects any persisted spawn for the current endpoint into
// the progress view. Returns true if it took over the panel.
async function restoreSpawnState() {
  const endpoint = els.endpoint.value;
  const resp = await bg({ type: 'get-spawn-state' });
  const spawning = (resp && resp.ok && resp.data && resp.data.spawning) || {};
  const state = spawning[endpoint];
  if (!state) return false;
  showCreateProgress();
  if (state.status === 'done' && state.result) renderProgressResult(state.result);
  else if (state.status === 'error') renderProgressError(state.error);
  else renderProgressRunning(state.message);
  return true;
}

async function submitCreate() {
  clearError();
  const endpoint = els.endpoint.value;
  if (!endpoint) {
    showError(new Error('Pick an endpoint first.'));
    return;
  }
  const name = validName();
  if (!name) {
    els.vmName.classList.add('invalid');
    els.vmName.focus();
    setStatus('Name must be a DNS label: letters, digits, internal hyphens.');
    return;
  }
  const node = els.vmNode.value;
  if (!node) {
    showError(new Error('Pick a node.'));
    return;
  }
  const net = selectedNetMode(els.vmNet);
  if (!net) {
    setStatus(`Addressing mode "${els.vmNet.value}" is not configured — run proxkey net ${els.vmNet.value} setup.`);
    return;
  }
  const params = {
    endpoint,
    name,
    node,
    os: els.vmOs.value,
    cores: intField(els.vmCores, 2),
    mem: intField(els.vmMem, 2048),
    disk: intField(els.vmDisk, 10),
    net,
  };
  showCreateProgress();
  renderProgressRunning('Starting…');
  setStatus(`Creating ${name} on ${node}…`);
  const resp = await bg({ type: 'spawn', params });
  if (!resp || !resp.ok) {
    renderProgressError((resp && resp.error) || 'Could not start spawn');
    setStatus('create failed');
  }
  // On success we simply wait for spawn-event messages / persisted state.
}

// Live spawn events pushed from the background service worker.
chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || msg.type !== 'spawn-event') return;
  if (msg.endpoint && msg.endpoint !== els.endpoint.value) return;
  if (!panelOpen()) return;
  showCreateProgress();
  if (msg.event === 'spawn-progress') renderProgressRunning(msg.message);
  else if (msg.event === 'spawn-done') {
    renderProgressResult(msg.result);
    setStatus(`Created ${msg.result.name} (vmid ${msg.result.vmid})`);
    loadBoxes();
  } else if (msg.event === 'spawn-error') {
    renderProgressError(msg.error);
    setStatus('create failed');
  }
});

// --- addressing (network mode) ----------------------------------------------

// netInfo is the host's answer to "which addressing modes are usable, and what
// overlay address does each guest already hold". It is entirely local on the
// host side — config plus the Nebula CA directory — so it is cheap enough to
// fetch when a panel opens and to keep for the popup's lifetime.
let netInfo = { modes: [], overlayIPs: {} };
let netInfoLoaded = false;

async function loadNetInfo(force) {
  if (netInfoLoaded && !force) return netInfo;
  try {
    const data = await host('netInfo', {});
    netInfo = {
      modes: data.modes || [],
      overlayIPs: data.overlayIPs || {},
    };
    netInfoLoaded = true;
  } catch (e) {
    // Addressing is an enhancement: a host that cannot answer must leave the
    // rest of the popup working, with the selector simply offering DHCP.
    netInfo = { modes: [], overlayIPs: {} };
  }
  return netInfo;
}

// fillNetSelect paints a mode selector. An unconfigured mode is still shown but
// disabled, so the operator learns the mode exists and what to run to enable it
// rather than wondering why it is missing.
function fillNetSelect(select, hintEl) {
  const modes = netInfo.modes.length
    ? netInfo.modes
    : [{ mode: 'dhcp', label: 'DHCP lease (default)', configured: true }];
  const previous = select.value;
  select.textContent = '';
  for (const m of modes) {
    const opt = document.createElement('option');
    opt.value = m.mode;
    opt.textContent = m.configured ? m.label : `${m.label} — not configured`;
    opt.disabled = !m.configured;
    select.appendChild(opt);
  }
  // Keep the operator's choice across a repaint when it is still selectable.
  const stillValid = modes.some((m) => m.mode === previous && m.configured);
  select.value = stillValid ? previous : 'dhcp';
  paintNetHint(select, hintEl);
}

// paintNetHint explains the current selection: the setup command for a mode that
// is not configured, or a one-line reminder of what the mode does.
function paintNetHint(select, hintEl) {
  if (!hintEl) return;
  const m = netInfo.modes.find((x) => x.mode === select.value);
  hintEl.textContent = '';
  hintEl.classList.remove('unavailable');
  if (!m || select.value === 'dhcp') {
    hintEl.hidden = true;
    return;
  }
  hintEl.hidden = false;
  if (!m.configured) {
    hintEl.classList.add('unavailable');
    hintEl.appendChild(document.createTextNode('Not configured — run '));
    const code = document.createElement('code');
    code.textContent = `proxkey net ${m.mode} setup`;
    hintEl.appendChild(code);
    return;
  }
  hintEl.textContent = NET_MODE_NOTES[m.mode] || '';
  if (!hintEl.textContent) hintEl.hidden = true;
}

const NET_MODE_NOTES = {
  static: 'Fixed LAN address assigned before boot — also skips the IP-discovery wait.',
  nebula: 'Adds a second, permanent address on your Nebula overlay.',
  tailscale: 'Adds a second, permanent address on your tailnet.',
};

// selectedNetMode returns the chosen mode, or null when it is not usable. A
// disabled <option> cannot normally be selected, so this is a backstop against a
// stale selection after a refresh.
function selectedNetMode(select) {
  const value = select.value || 'dhcp';
  if (value === 'dhcp') return 'dhcp';
  const m = netInfo.modes.find((x) => x.mode === value);
  return m && m.configured ? value : null;
}

// --- create K8s cluster -----------------------------------------------------

let k8sNodesLoadedFor = null; // endpoint the k8s node dropdown was last filled for

function k8sPanelOpen() {
  return !els.k8sPanel.hidden;
}

function showK8sForm() {
  els.k8sForm.hidden = false;
  els.k8sProgress.hidden = true;
}

function showK8sProgress() {
  els.k8sForm.hidden = true;
  els.k8sProgress.hidden = false;
}

async function openK8sPanel() {
  closeCreatePanel(); // one create surface at a time
  els.k8sPanel.hidden = false;
  els.newk8s.classList.add('active');
  const restored = await restoreK8sState();
  if (!restored) {
    showK8sForm();
    await loadNetInfo();
    fillNetSelect(els.k8sNet, els.k8sNetHint);
    await loadK8sNodes();
    await loadClusters();
  }
}

function closeK8sPanel() {
  els.k8sPanel.hidden = true;
  els.newk8s.classList.remove('active');
}

async function loadK8sNodes(force) {
  const endpoint = els.endpoint.value;
  if (!endpoint) return;
  if (!force && k8sNodesLoadedFor === endpoint && els.k8sNode.options.length) return;
  const prev = els.k8sNode.value;
  els.k8sNode.textContent = '';
  const loading = document.createElement('option');
  loading.value = '';
  loading.textContent = 'Loading nodes…';
  els.k8sNode.appendChild(loading);
  els.k8sNode.disabled = true;
  els.k8sCreate.disabled = true;
  try {
    const data = await host('nodes', { endpoint });
    const nodes = (data && data.nodes) || [];
    els.k8sNode.textContent = '';
    if (!nodes.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No nodes';
      els.k8sNode.appendChild(opt);
      return;
    }
    for (const n of nodes) {
      const opt = document.createElement('option');
      opt.value = n;
      opt.textContent = n;
      els.k8sNode.appendChild(opt);
    }
    if (prev && nodes.includes(prev)) els.k8sNode.value = prev;
    els.k8sNode.disabled = false;
    els.k8sCreate.disabled = false;
    k8sNodesLoadedFor = endpoint;
  } catch (e) {
    els.k8sNode.textContent = '';
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = 'Could not list nodes';
    els.k8sNode.appendChild(opt);
    showError(e);
  }
}

function validClusterName() {
  const name = els.k8sName.value.trim();
  const ok = CLUSTER_NAME_RE.test(name);
  els.k8sName.classList.toggle('invalid', name.length > 0 && !ok);
  return ok ? name : null;
}

function copyLine(text, cls) {
  const line = document.createElement('span');
  line.className = cls || 'copy';
  line.textContent = text;
  line.title = 'Click to copy';
  line.addEventListener('click', () => {
    navigator.clipboard.writeText(text).then(
      () => setStatus(`Copied: ${text}`),
      () => setStatus('Copy failed')
    );
  });
  return line;
}

// Nodes are provisioned in parallel, so per-node progress arrives interleaved
// and prefixed by the host as "[lab-2] installing microk8s…". Replacing a single
// line with each message would flicker between nodes and lose all but the last;
// instead each node keeps its own line, and unprefixed build-wide messages go to
// the headline.
const NODE_PREFIX_RE = /^\[([^\]]+)\]\s*(.*)$/;
let k8sNodeLines = new Map(); // node name -> latest message

function resetK8sNodeLines() {
  k8sNodeLines = new Map();
}

function renderK8sRunning(message) {
  els.k8sSpinner.hidden = false;
  els.k8sProgressTitle.textContent = 'Creating cluster…';

  const m = NODE_PREFIX_RE.exec(message || '');
  if (m) {
    k8sNodeLines.set(m[1], m[2]);
  } else if (message) {
    els.k8sProgressMsg.textContent = message;
  } else if (!els.k8sProgressMsg.textContent) {
    els.k8sProgressMsg.textContent = 'Working…';
  }

  paintK8sNodeLines();
  els.k8sProgressResult.hidden = true;
  els.k8sProgressDismiss.hidden = true;
}

// paintK8sNodeLines rebuilds the per-node block under the headline. Names are
// sorted so a node never jumps position as its message changes.
function paintK8sNodeLines() {
  let block = els.k8sProgressResult.parentElement.querySelector('.progress-nodes');
  if (!k8sNodeLines.size) {
    if (block) block.remove();
    return;
  }
  if (!block) {
    block = document.createElement('div');
    block.className = 'progress-nodes';
    els.k8sProgressMsg.insertAdjacentElement('afterend', block);
  }
  block.textContent = '';
  for (const name of [...k8sNodeLines.keys()].sort()) {
    const row = document.createElement('div');
    row.className = 'progress-node';
    const who = document.createElement('span');
    who.className = 'pn-name';
    who.textContent = name;
    const what = document.createElement('span');
    what.className = 'pn-msg';
    what.textContent = k8sNodeLines.get(name);
    row.appendChild(who);
    row.appendChild(what);
    block.appendChild(row);
  }
}

// clearK8sNodeLines removes the per-node block once the build ends, so a result
// or an error is not shown under stale in-progress chatter.
function clearK8sNodeLines() {
  resetK8sNodeLines();
  paintK8sNodeLines();
}

function renderK8sError(message) {
  clearK8sNodeLines();
  els.k8sSpinner.hidden = true;
  els.k8sProgressTitle.textContent = 'Cluster operation failed';
  els.k8sProgressMsg.textContent = '';
  els.k8sProgressResult.hidden = false;
  els.k8sProgressResult.classList.add('error');
  els.k8sProgressResult.textContent = message || 'Unknown error';
  els.k8sProgressDismiss.hidden = false;
}

function renderK8sResult(result) {
  clearK8sNodeLines();
  els.k8sSpinner.hidden = true;
  els.k8sProgressTitle.textContent = 'Cluster created';
  const nodes = result.nodes || [];
  els.k8sProgressMsg.textContent = `${result.cluster} — ${nodes.length} node(s)`;
  els.k8sProgressResult.hidden = false;
  els.k8sProgressResult.classList.remove('error');
  els.k8sProgressResult.textContent = '';

  for (const n of nodes) {
    const line = document.createElement('span');
    line.className = 'node-line';
    const host = n.host ? n.host : 'ip pending';
    // Both addresses are true and they mean different things: the lease is how
    // proxkey reaches the guest today, the overlay address is what the cluster
    // is built on and will not change.
    const addr = n.overlay_ip ? `${n.overlay_ip} (overlay) · ${host}` : host;
    line.textContent = `${n.name}  ${addr}  ${n.role || ''}`.trim();
    els.k8sProgressResult.appendChild(line);
  }
  if (result.network) {
    const net = document.createElement('span');
    net.className = 'node-line';
    net.textContent = `addressing: ${result.network}`;
    els.k8sProgressResult.appendChild(net);
  }

  if (result.context) {
    els.k8sProgressResult.appendChild(copyLine(`kubectl --context ${result.context} get nodes`));
  }

  // Merge failed but the cluster is up: surface it distinctly and give the
  // exact repair command. config_merged is false in this case.
  if (result.config_merged === false) {
    const warn = document.createElement('span');
    warn.className = 'config-warn';
    warn.textContent =
      'Cluster is up, but the kubeconfig was not merged locally — kubectl must be on the ' +
      'PATH of the host binary process. Finish the merge with:';
    els.k8sProgressResult.appendChild(warn);
    els.k8sProgressResult.appendChild(copyLine(`proxkey k8s config --name ${result.cluster}`));
  } else if (result.warning) {
    const w = document.createElement('span');
    w.className = 'warn';
    w.textContent = `⚠ ${result.warning}`;
    els.k8sProgressResult.appendChild(w);
  }
  els.k8sProgressDismiss.hidden = false;
}

function renderK8sDestroyResult(result) {
  clearK8sNodeLines();
  els.k8sSpinner.hidden = true;
  els.k8sProgressTitle.textContent = 'Cluster destroyed';
  const deleted = result.deleted || [];
  els.k8sProgressMsg.textContent = `${result.cluster} — ${deleted.length} VM(s) removed`;
  els.k8sProgressResult.hidden = false;
  els.k8sProgressResult.classList.remove('error');
  els.k8sProgressResult.textContent = '';
  for (const n of deleted) {
    const line = document.createElement('span');
    line.className = 'node-line';
    line.textContent = `${n.name}  vmid ${n.vmid}  ${n.node || ''}`.trim();
    els.k8sProgressResult.appendChild(line);
  }
  if (result.warning) {
    const w = document.createElement('span');
    w.className = 'warn';
    w.textContent = `⚠ ${result.warning}`;
    els.k8sProgressResult.appendChild(w);
  }
  els.k8sProgressDismiss.hidden = false;
}

// restoreK8sState reflects any persisted cluster op for the current endpoint into
// the progress view. Returns true if it took over the panel.
async function restoreK8sState() {
  const endpoint = els.endpoint.value;
  const resp = await bg({ type: 'get-k8s-state' });
  const ops = (resp && resp.ok && resp.data && resp.data.k8sOp) || {};
  const state = ops[endpoint];
  if (!state) return false;
  showK8sProgress();
  if (state.status === 'done' && state.result) {
    if (state.op === 'destroy') renderK8sDestroyResult(state.result);
    else renderK8sResult(state.result);
  } else if (state.status === 'error') {
    renderK8sError(state.error);
  } else {
    renderK8sRunning(state.message);
  }
  return true;
}

async function submitK8sCreate() {
  clearError();
  const endpoint = els.endpoint.value;
  if (!endpoint) {
    showError(new Error('Pick an endpoint first.'));
    return;
  }
  const name = validClusterName();
  if (!name) {
    els.k8sName.classList.add('invalid');
    els.k8sName.focus();
    setStatus('Cluster name: lowercase letters, digits, hyphens; start with a letter or digit.');
    return;
  }
  const node = els.k8sNode.value;
  if (!node) {
    showError(new Error('Pick a node.'));
    return;
  }
  const net = selectedNetMode(els.k8sNet);
  if (!net) {
    setStatus(`Addressing mode "${els.k8sNet.value}" is not configured — run proxkey net ${els.k8sNet.value} setup.`);
    return;
  }
  const params = {
    endpoint,
    cluster: name,
    node,
    nodes: intField(els.k8sNodes, 3),
    os: els.k8sOs.value,
    cores: intField(els.k8sCores, 2),
    mem: intField(els.k8sMem, 4096),
    disk: intField(els.k8sDisk, 10),
    addons: els.k8sAddons.value.trim(),
    net,
  };
  showK8sProgress();
  resetK8sNodeLines();
  renderK8sRunning('Starting…');
  setStatus(`Creating cluster ${name} on ${node}…`);
  const resp = await bg({ type: 'k8s-create', params });
  if (!resp || !resp.ok) {
    renderK8sError((resp && resp.error) || 'Could not start cluster create');
    setStatus('create failed');
  }
  // On success we wait for k8s-event messages / persisted state.
}

// --- clusters list + destroy ------------------------------------------------

async function loadClusters() {
  const endpoint = els.endpoint.value;
  if (!endpoint) return;
  els.k8sClusters.textContent = '';
  const loading = document.createElement('div');
  loading.className = 'empty';
  loading.textContent = 'Loading clusters…';
  els.k8sClusters.appendChild(loading);
  try {
    const resp = await bg({ type: 'k8s-list', endpoint });
    if (!resp || !resp.ok) throw new Error((resp && resp.error) || 'Could not list clusters');
    const clusters = (resp.data && resp.data.clusters) || [];
    renderClusters(clusters);
  } catch (e) {
    els.k8sClusters.textContent = '';
    const err = document.createElement('div');
    err.className = 'empty';
    err.textContent = 'Could not list clusters.';
    els.k8sClusters.appendChild(err);
    showError(e);
  }
}

function renderClusters(clusters) {
  els.k8sClusters.textContent = '';
  if (!clusters.length) {
    const none = document.createElement('div');
    none.className = 'empty';
    none.textContent = 'No clusters yet.';
    els.k8sClusters.appendChild(none);
    return;
  }
  for (const c of clusters) {
    els.k8sClusters.appendChild(buildClusterRow(c));
  }
}

function buildClusterRow(cluster) {
  const row = document.createElement('div');
  row.className = 'cluster-row';

  const info = document.createElement('div');
  info.className = 'cluster-info';
  const cn = document.createElement('span');
  cn.className = 'cn';
  cn.textContent = cluster.name;
  const meta = document.createElement('span');
  meta.className = 'cmeta';
  const count = (cluster.nodes || []).length;
  meta.textContent = `${count} node${count === 1 ? '' : 's'}`;
  if (cluster.has_context) {
    const ctx = document.createElement('span');
    ctx.className = 'ctx';
    ctx.textContent = `  · ${cluster.context}`;
    meta.appendChild(ctx);
  }
  info.appendChild(cn);
  info.appendChild(meta);

  const destroyBtn = document.createElement('button');
  destroyBtn.className = 'btn btn-small btn-ghost';
  destroyBtn.textContent = 'Destroy';

  row.appendChild(info);
  row.appendChild(destroyBtn);

  destroyBtn.addEventListener('click', () => {
    els.k8sClusters.replaceChild(buildDestroyConfirm(cluster, row), row);
  });
  return row;
}

// buildDestroyConfirm returns an inline confirmation that requires the operator
// to type the exact cluster name before the destroy button enables — the popup
// gate the host also enforces (it refuses a destroy whose "confirm" != name).
function buildDestroyConfirm(cluster, originalRow) {
  const box = document.createElement('div');
  box.className = 'cluster-confirm';

  const warn = document.createElement('span');
  warn.className = 'warn';
  warn.textContent =
    `This permanently deletes every VM named ${cluster.name}-N and removes the ` +
    `local kube context. Type "${cluster.name}" to confirm.`;
  box.appendChild(warn);

  const input = document.createElement('input');
  input.type = 'text';
  input.placeholder = cluster.name;
  input.autocomplete = 'off';
  input.spellcheck = false;
  box.appendChild(input);

  const actions = document.createElement('div');
  actions.className = 'cluster-confirm-actions';
  const confirmBtn = document.createElement('button');
  confirmBtn.className = 'btn btn-small btn-danger';
  confirmBtn.textContent = 'Destroy';
  confirmBtn.disabled = true;
  const cancelBtn = document.createElement('button');
  cancelBtn.className = 'btn btn-small btn-ghost';
  cancelBtn.textContent = 'Cancel';
  actions.appendChild(confirmBtn);
  actions.appendChild(cancelBtn);
  box.appendChild(actions);

  input.addEventListener('input', () => {
    confirmBtn.disabled = input.value.trim() !== cluster.name;
  });
  cancelBtn.addEventListener('click', () => {
    els.k8sClusters.replaceChild(originalRow, box);
  });
  confirmBtn.addEventListener('click', async () => {
    if (input.value.trim() !== cluster.name) return;
    clearError();
    const endpoint = els.endpoint.value;
    const params = { endpoint, cluster: cluster.name, confirm: cluster.name };
    showK8sProgress();
    els.k8sSpinner.hidden = false;
    els.k8sProgressTitle.textContent = 'Destroying cluster…';
    els.k8sProgressMsg.textContent = 'Starting…';
    els.k8sProgressResult.hidden = true;
    els.k8sProgressDismiss.hidden = true;
    setStatus(`Destroying cluster ${cluster.name}…`);
    const resp = await bg({ type: 'k8s-destroy', params });
    if (!resp || !resp.ok) {
      renderK8sError((resp && resp.error) || 'Could not start cluster destroy');
      setStatus('destroy failed');
    }
  });
  input.focus();
  return box;
}

// Live cluster-op events pushed from the background service worker.
chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || msg.type !== 'k8s-event') return;
  if (msg.endpoint && msg.endpoint !== els.endpoint.value) return;
  if (!k8sPanelOpen()) return;
  showK8sProgress();
  if (msg.event === 'k8s-progress') {
    if (msg.op === 'destroy') {
      els.k8sSpinner.hidden = false;
      els.k8sProgressTitle.textContent = 'Destroying cluster…';
      els.k8sProgressMsg.textContent = msg.message || 'Working…';
      els.k8sProgressResult.hidden = true;
      els.k8sProgressDismiss.hidden = true;
    } else {
      renderK8sRunning(msg.message);
    }
  } else if (msg.event === 'k8s-done') {
    if (msg.op === 'destroy') {
      renderK8sDestroyResult(msg.result);
      setStatus(`Destroyed ${msg.result.cluster}`);
      loadBoxes();
    } else {
      renderK8sResult(msg.result);
      setStatus(`Created cluster ${msg.result.cluster}`);
      loadBoxes();
    }
  } else if (msg.event === 'k8s-error') {
    renderK8sError(msg.error);
    setStatus('cluster operation failed');
  }
});

// --- wiring -----------------------------------------------------------------

els.newvm.addEventListener('click', () => {
  if (panelOpen()) closeCreatePanel();
  else openCreatePanel();
});
els.vmClose.addEventListener('click', closeCreatePanel);
els.vmCreate.addEventListener('click', submitCreate);
els.vmNet.addEventListener('change', () => paintNetHint(els.vmNet, els.vmNetHint));
els.vmName.addEventListener('input', validName);
els.progressDismiss.addEventListener('click', () => {
  bg({ type: 'clear-spawn-state', endpoint: els.endpoint.value });
  els.vmName.value = '';
  els.vmName.classList.remove('invalid');
  showCreateForm();
  loadNodes();
});

els.newk8s.addEventListener('click', () => {
  if (k8sPanelOpen()) closeK8sPanel();
  else openK8sPanel();
});
els.k8sClose.addEventListener('click', closeK8sPanel);
els.k8sCreate.addEventListener('click', submitK8sCreate);
els.k8sNet.addEventListener('change', () => paintNetHint(els.k8sNet, els.k8sNetHint));
els.k8sName.addEventListener('input', validClusterName);
els.k8sRefreshClusters.addEventListener('click', () => loadClusters());
els.k8sProgressDismiss.addEventListener('click', () => {
  bg({ type: 'clear-k8s-state', endpoint: els.endpoint.value });
  els.k8sName.value = '';
  els.k8sName.classList.remove('invalid');
  els.k8sProgressResult.classList.remove('error');
  showK8sForm();
  loadK8sNodes();
  loadClusters();
});

els.errorDismiss.addEventListener('click', clearError);

els.endpoint.addEventListener('change', () => {
  chrome.storage.local.set({ lastEndpoint: els.endpoint.value });
  nodesLoadedFor = null;
  k8sNodesLoadedFor = null;
  loadBoxes();
  if (panelOpen()) openCreatePanel(); // re-resolve nodes + spawn state for the new endpoint
  if (k8sPanelOpen()) openK8sPanel(); // re-resolve nodes + cluster op + list for the new endpoint
});

els.refresh.addEventListener('click', async () => {
  clearError();
  try {
    await loadEndpoints({ force: true });
    await loadBoxes();
    await updateEnableAffordance();
  } catch (e) {
    showError(e);
  }
});

async function init() {
  try {
    const endpoints = await loadEndpoints({});
    await restoreLastEndpoint();
    if (endpoints.length) await loadBoxes();
    else {
      showList('empty');
      els.empty.textContent = 'No endpoints. Check the host config.';
    }
  } catch (e) {
    showList('empty');
    els.empty.textContent = 'Native host unavailable.';
    showError(e);
  }
  updateEnableAffordance();
  // If a spawn is mid-flight (or freshly finished) for this endpoint, surface it
  // even though the popup was closed and reopened.
  try {
    const resp = await bg({ type: 'get-spawn-state' });
    const spawning = (resp && resp.ok && resp.data && resp.data.spawning) || {};
    if (spawning[els.endpoint.value]) await openCreatePanel();
  } catch (e) { /* non-fatal */ }
  // Likewise surface a mid-flight (or freshly finished) cluster op. A spawn and a
  // cluster op cannot both be running (the host serializes them), so at most one
  // panel opens here.
  try {
    const resp = await bg({ type: 'get-k8s-state' });
    const ops = (resp && resp.ok && resp.data && resp.data.k8sOp) || {};
    if (ops[els.endpoint.value] && !panelOpen()) await openK8sPanel();
  } catch (e) { /* non-fatal */ }
}

init();
