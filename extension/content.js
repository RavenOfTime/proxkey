// proxkey — Proxmox ExtJS create-wizard integration.
//
// Injects a "⚡ Keyify after create" checkbox into the footer toolbar of the
// "Create: Virtual Machine" / "Create: CT" ExtJS windows. When the Finish
// button of an armed wizard is clicked, tells the background to start watching
// for the new box. Deliberately loose about ExtJS internals: matches on visible
// title text and the "Finish" button label only — no form scraping.

(function () {
  'use strict';

  const TITLE_PREFIXES = ['Create: Virtual Machine', 'Create: CT'];
  // Per-window arm state; keyed by the .x-window element so it survives ExtJS
  // rebuilding the footer toolbar (the window element itself is stable).
  const stateMap = new WeakMap();

  // --- style (injected once; does not depend on ExtJS CSS classes) ---------
  function injectStyleOnce() {
    if (document.getElementById('proxkey-style')) return;
    const style = document.createElement('style');
    style.id = 'proxkey-style';
    style.textContent = `
      .proxkey-keyify-toggle {
        display: inline-flex; align-items: center; gap: 6px;
        margin: 0 10px; padding: 3px 8px;
        font: 12px/1.4 -apple-system, "Segoe UI", Tahoma, sans-serif;
        color: #ffce54; cursor: pointer; user-select: none;
        border: 1px solid rgba(255,206,84,0.5); border-radius: 4px;
        background: rgba(255,206,84,0.08); white-space: nowrap;
        vertical-align: middle;
      }
      .proxkey-keyify-toggle input { margin: 0; cursor: pointer; accent-color: #ffce54; }
    `;
    (document.head || document.documentElement).appendChild(style);
  }

  // --- helpers -------------------------------------------------------------
  function btnText(btn) {
    const inner = btn.querySelector('.x-btn-inner');
    return ((inner ? inner.textContent : btn.textContent) || '').trim();
  }

  function windowTitle(win) {
    const el = win.querySelector(
      '.x-title-text, .x-window-header-title-default, .x-window-header .x-title, .x-header-text'
    );
    let t = el ? el.textContent : '';
    if (!t) {
      const h = win.querySelector('.x-window-header');
      t = h ? h.textContent : '';
    }
    return (t || '').trim();
  }

  function isCreateWindow(win) {
    const t = windowTitle(win);
    return TITLE_PREFIXES.some((p) => t.startsWith(p));
  }

  // Read the VM ID the wizard is about to create.
  //
  // This is the one piece of form scraping we do, and it earns its keep: with an
  // ID the native host keys exactly that guest, and without one it falls back to
  // "the next guest created here", which would also match a guest someone else
  // creates in the same window. Failure is fine — the host still bounds the
  // watch by count and by time — so this stays best-effort and never throws.
  function readVMID(win) {
    try {
      const input = win.querySelector('input[name="vmid"]');
      if (!input) return 0;
      const n = parseInt(String(input.value).trim(), 10);
      return Number.isInteger(n) && n > 0 ? n : 0;
    } catch (err) {
      return 0;
    }
  }

  function findFooterToolbar(win) {
    const toolbars = win.querySelectorAll('.x-toolbar');
    for (const tb of toolbars) {
      const btns = tb.querySelectorAll('.x-btn');
      for (const b of btns) {
        const t = btnText(b);
        if (t === 'Finish' || t === 'Next') return tb;
      }
    }
    return toolbars.length ? toolbars[toolbars.length - 1] : null;
  }

  function buildToggle(win) {
    const label = document.createElement('label');
    label.className = 'proxkey-keyify-toggle';
    label.dataset.proxkey = 'toggle';
    label.title = 'When checked, proxkey watches for this new box and provisions your SSH key automatically.';

    const cb = document.createElement('input');
    cb.type = 'checkbox';

    let state = stateMap.get(win);
    if (!state) {
      state = { checked: false };
      stateMap.set(win, state);
    }
    cb.checked = state.checked;
    cb.addEventListener('change', () => { state.checked = cb.checked; });
    // Don't let ExtJS treat our click as a toolbar action.
    label.addEventListener('mousedown', (e) => e.stopPropagation());
    label.addEventListener('click', (e) => e.stopPropagation());

    const text = document.createElement('span');
    text.textContent = '⚡ Keyify after create';

    label.appendChild(cb);
    label.appendChild(text);
    return label;
  }

  function ensureInjected() {
    const wins = document.querySelectorAll('.x-window');
    for (const win of wins) {
      if (!isCreateWindow(win)) continue;
      const footer = findFooterToolbar(win);
      if (!footer) continue;
      if (footer.querySelector('[data-proxkey="toggle"]')) continue;
      injectStyleOnce();
      footer.insertBefore(buildToggle(win), footer.firstChild);
    }
  }

  // --- Finish click (document-level, capture; survives footer rebuilds) ----
  function onDocumentClick(e) {
    const target = e.target;
    if (!target || !target.closest) return;
    const btn = target.closest('.x-btn');
    if (!btn) return;
    if (btnText(btn) !== 'Finish') return;
    const win = btn.closest('.x-window');
    if (!win || !isCreateWindow(win)) return;
    const state = stateMap.get(win);
    if (!state || !state.checked) return;
    try {
      chrome.runtime.sendMessage({ type: 'wizard-armed', vmid: readVMID(win) }, () => {
        // Swallow "receiving end does not exist" if SW is mid-restart.
        void chrome.runtime.lastError;
      });
    } catch (err) {
      // Extension context invalidated (reload) — nothing to do.
    }
  }

  document.addEventListener('click', onDocumentClick, true);

  // --- observe DOM for wizard windows appearing / re-rendering -------------
  let debounce = null;
  const observer = new MutationObserver(() => {
    if (debounce) return;
    debounce = setTimeout(() => {
      debounce = null;
      try {
        ensureInjected();
      } catch (err) {
        console.warn('[proxkey] inject pass failed', err);
      }
    }, 150);
  });

  function start() {
    if (!document.body) {
      document.addEventListener('DOMContentLoaded', start, { once: true });
      return;
    }
    observer.observe(document.body, { childList: true, subtree: true });
    ensureInjected();
  }

  start();
})();
