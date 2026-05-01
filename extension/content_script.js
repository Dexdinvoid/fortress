/**
 * content_script.js — Injected on every page for form detection and autofill.
 *
 * Detects login forms, captures credentials on submit, shows save popup,
 * and provides autofill on revisit. Communicates with background.js via
 * chrome.runtime.sendMessage.
 */

(function () {
  'use strict';

  // Don't run on extension pages or FortressID itself
  if (window.location.protocol === 'chrome-extension:') return;
  if (window.location.hostname === 'localhost' && window.location.port === '8000') return;

  const FORTRESS_STYLES = {
    primary: '#8B5CF6',
    primaryHover: '#7C3AED',
    bg: '#0E0E1C',
    bgCard: '#1A1A2E',
    border: 'rgba(139, 92, 246, 0.2)',
    text: '#E2E8F0',
    textMuted: '#94A3B8',
    success: '#10B981',
    danger: '#EF4444',
    font: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
    mono: '"JetBrains Mono", "Fira Code", monospace',
  };

  let _formDetected = null;
  let _savePopupEl = null;

  // ── Initialize ────────────────────────────────────────────

  function init() {
    // Try immediate detection
    const form = detectLoginFormOnPage();
    if (form) {
      setupFormInterception(form);
      checkForAutofill(form);
    } else {
      // Watch for dynamically loaded forms (SPAs)
      observeForForms();
    }
  }

  // ── Form detection ────────────────────────────────────────

  const USERNAME_SELECTORS = [
    'input[autocomplete="username"]',
    'input[autocomplete="email"]',
    'input[type="email"]',
    'input[name*="user" i]', 'input[name*="email" i]',
    'input[name*="login" i]', 'input[id*="user" i]',
    'input[id*="email" i]', 'input[id*="login" i]',
    'input[placeholder*="email" i]', 'input[placeholder*="user" i]',
    'input[type="text"]',
  ];

  function detectLoginFormOnPage() {
    const pwFields = document.querySelectorAll('input[type="password"]:not([aria-hidden="true"])');
    if (pwFields.length === 0) return null;

    const passwordEl = Array.from(pwFields).find(el => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
    if (!passwordEl) return null;

    const scope = passwordEl.closest('form') || document;
    let usernameEl = null;

    for (const sel of USERNAME_SELECTORS) {
      const candidates = scope.querySelectorAll(sel);
      for (const el of candidates) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (el === passwordEl || el.type === 'password' || el.type === 'hidden') continue;
        usernameEl = el;
        break;
      }
      if (usernameEl) break;
    }

    return {
      usernameEl,
      passwordEl,
      formEl: passwordEl.closest('form'),
      domain: window.location.hostname,
    };
  }

  function observeForForms() {
    let timer = null;
    const obs = new MutationObserver(() => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        const form = detectLoginFormOnPage();
        if (form) {
          setupFormInterception(form);
          checkForAutofill(form);
          obs.disconnect();
        }
      }, 500);
    });
    obs.observe(document.body || document.documentElement, { childList: true, subtree: true });
    setTimeout(() => obs.disconnect(), 30000);
  }

  // ── Form submission interception ──────────────────────────

  function setupFormInterception(form) {
    _formDetected = form;

    const capture = () => {
      const username = form.usernameEl ? form.usernameEl.value : '';
      const password = form.passwordEl.value;
      if (!password) return;

      chrome.runtime.sendMessage({
        type: 'SAVE_CREDENTIALS',
        payload: { username, password, domain: form.domain },
      }, (response) => {
        if (chrome.runtime.lastError) return;
        if (!response) return;

        if (response.error === 'NOT_LOGGED_IN') {
          showNotLoggedInBanner();
        } else if (response.error === 'VAULT_LOCKED') {
          showMasterPasswordPrompt(username, password, form.domain);
        } else if (response.success) {
          showSavedConfirmation(form.domain);
        }
      });
    };

    // Listen on form submit
    if (form.formEl) {
      form.formEl.addEventListener('submit', capture, { capture: true });
    }

    // Enter key on password field
    form.passwordEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') setTimeout(capture, 50);
    });

    // Submit button clicks
    const btns = (form.formEl || document).querySelectorAll(
      'button[type="submit"], input[type="submit"], button:not([type])'
    );
    btns.forEach(b => b.addEventListener('click', () => setTimeout(capture, 50), { capture: true }));
  }

  // ── Autofill check on page load ───────────────────────────

  function checkForAutofill(form) {
    chrome.runtime.sendMessage({ type: 'CHECK_VAULT', domain: form.domain }, (response) => {
      if (chrome.runtime.lastError) return;
      if (response && response.exists) {
        injectAutofillHint(form, response.cid, response.salt);
      }
    });
  }

  function injectAutofillHint(form, cid, salt) {
    if (!form.usernameEl && !form.passwordEl) return;

    const targetEl = form.usernameEl || form.passwordEl;
    const hint = document.createElement('div');
    hint.id = 'fortress-autofill-hint';
    hint.innerHTML = '🔑';
    hint.title = 'FortressID — Click to autofill';
    Object.assign(hint.style, {
      position: 'absolute',
      right: '8px',
      top: '50%',
      transform: 'translateY(-50%)',
      cursor: 'pointer',
      fontSize: '16px',
      zIndex: '999999',
      background: FORTRESS_STYLES.bgCard,
      borderRadius: '4px',
      padding: '2px 6px',
      border: '1px solid ' + FORTRESS_STYLES.border,
      transition: 'transform 0.15s ease',
    });

    // Position relative to the input
    const wrapper = targetEl.parentElement;
    if (wrapper) {
      wrapper.style.position = 'relative';
      wrapper.appendChild(hint);
    }

    hint.addEventListener('mouseenter', () => { hint.style.transform = 'translateY(-50%) scale(1.15)'; });
    hint.addEventListener('mouseleave', () => { hint.style.transform = 'translateY(-50%)'; });

    hint.addEventListener('click', async (e) => {
      e.preventDefault();
      e.stopPropagation();

      // Check if vault is unlocked
      chrome.runtime.sendMessage({ type: 'GET_STATUS' }, async (status) => {
        if (status.state === 'unlocked') {
          performAutofill(form, cid);
        } else if (status.state === 'locked') {
          showMasterPasswordPromptForAutofill(form, cid);
        } else {
          showNotLoggedInBanner();
        }
      });
    });
  }

  async function performAutofill(form, cid) {
    try {
      // Fetch encrypted blob from IPFS
      const gateways = [
        'https://gateway.pinata.cloud/ipfs/' + cid,
        'https://dweb.link/ipfs/' + cid,
        'https://ipfs.io/ipfs/' + cid,
      ];

      let encryptedBlob = null;
      for (const url of gateways) {
        try {
          const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
          if (res.ok) { encryptedBlob = await res.text(); break; }
        } catch (_) { continue; }
      }

      if (!encryptedBlob) {
        showToast('Failed to fetch credentials', 'error');
        return;
      }

      // Ask background to decrypt
      chrome.runtime.sendMessage({
        type: 'DECRYPT_BLOB',
        blob: encryptedBlob,
      }, (result) => {
        if (result && result.success) {
          const creds = JSON.parse(result.plaintext);
          fillCredentials(form, creds.username, creds.password);
          showToast('Credentials filled!', 'success');
        } else {
          showToast('Decryption failed', 'error');
        }
      });
    } catch (err) {
      showToast('Autofill failed', 'error');
    }
  }

  function fillCredentials(form, username, password) {
    const nativeSetter = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype, 'value'
    ).set;

    if (form.usernameEl && username) {
      nativeSetter.call(form.usernameEl, username);
      form.usernameEl.dispatchEvent(new Event('input', { bubbles: true }));
      form.usernameEl.dispatchEvent(new Event('change', { bubbles: true }));
    }

    if (form.passwordEl && password) {
      nativeSetter.call(form.passwordEl, password);
      form.passwordEl.dispatchEvent(new Event('input', { bubbles: true }));
      form.passwordEl.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }

  // ── UI Elements (injected into pages) ─────────────────────

  function showSavedConfirmation(domain) {
    showToast('Saved to FortressID vault! (' + domain + ')', 'success');
  }

  function showNotLoggedInBanner() {
    if (document.getElementById('fortress-banner')) return;

    const banner = document.createElement('div');
    banner.id = 'fortress-banner';
    Object.assign(banner.style, {
      position: 'fixed', top: '0', left: '0', right: '0',
      padding: '12px 20px', zIndex: '2147483647',
      background: 'linear-gradient(135deg, ' + FORTRESS_STYLES.bg + ', ' + FORTRESS_STYLES.bgCard + ')',
      borderBottom: '2px solid ' + FORTRESS_STYLES.primary,
      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
      fontFamily: FORTRESS_STYLES.font, fontSize: '13px', color: FORTRESS_STYLES.text,
      boxShadow: '0 4px 20px rgba(0,0,0,0.5)',
    });

    banner.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;">
        <span style="font-size:18px;">🛡</span>
        <span>Log in to <strong style="color:${FORTRESS_STYLES.primary}">FortressID</strong> to save passwords</span>
      </div>
      <div style="display:flex;gap:8px;">
        <button id="fortress-login-btn" style="
          background:${FORTRESS_STYLES.primary};color:#fff;border:none;padding:6px 16px;
          border-radius:6px;cursor:pointer;font-size:12px;font-weight:600;
        ">Log In</button>
        <button id="fortress-dismiss-btn" style="
          background:transparent;color:${FORTRESS_STYLES.textMuted};border:1px solid ${FORTRESS_STYLES.border};
          padding:6px 12px;border-radius:6px;cursor:pointer;font-size:12px;
        ">✕</button>
      </div>`;

    document.body.appendChild(banner);

    document.getElementById('fortress-login-btn').addEventListener('click', () => {
      window.open('http://localhost:8000/auth.html', '_blank');
      banner.remove();
    });
    document.getElementById('fortress-dismiss-btn').addEventListener('click', () => banner.remove());

    setTimeout(() => { if (banner.parentElement) banner.remove(); }, 10000);
  }

  function showMasterPasswordPrompt(username, password, domain) {
    if (document.getElementById('fortress-unlock-modal')) return;

    const overlay = document.createElement('div');
    overlay.id = 'fortress-unlock-modal';
    Object.assign(overlay.style, {
      position: 'fixed', inset: '0', zIndex: '2147483647',
      background: 'rgba(0,0,0,0.7)', backdropFilter: 'blur(4px)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      fontFamily: FORTRESS_STYLES.font,
    });

    overlay.innerHTML = `
      <div style="
        background:${FORTRESS_STYLES.bgCard};border:1px solid ${FORTRESS_STYLES.border};
        border-radius:12px;padding:28px;max-width:380px;width:90%;
        box-shadow:0 20px 60px rgba(0,0,0,0.5);
      ">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:16px;">
          <span style="font-size:24px;">🔒</span>
          <h3 style="margin:0;color:${FORTRESS_STYLES.text};font-size:16px;">Unlock FortressID Vault</h3>
        </div>
        <p style="color:${FORTRESS_STYLES.textMuted};font-size:12px;margin-bottom:16px;">
          Enter your master password to save credentials for <strong style="color:${FORTRESS_STYLES.primary}">${domain}</strong>
        </p>
        <input type="password" id="fortress-mp-input" placeholder="Master Password" style="
          width:100%;padding:10px 14px;background:${FORTRESS_STYLES.bg};color:${FORTRESS_STYLES.text};
          border:1px solid ${FORTRESS_STYLES.border};border-radius:8px;font-size:14px;
          font-family:${FORTRESS_STYLES.mono};box-sizing:border-box;margin-bottom:12px;outline:none;
        ">
        <div style="display:flex;gap:8px;">
          <button id="fortress-mp-unlock" style="
            flex:1;background:${FORTRESS_STYLES.primary};color:#fff;border:none;
            padding:10px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px;
          ">Unlock & Save</button>
          <button id="fortress-mp-cancel" style="
            background:transparent;color:${FORTRESS_STYLES.textMuted};border:1px solid ${FORTRESS_STYLES.border};
            padding:10px 16px;border-radius:8px;cursor:pointer;font-size:13px;
          ">Cancel</button>
        </div>
        <div id="fortress-mp-error" style="color:${FORTRESS_STYLES.danger};font-size:11px;margin-top:8px;display:none;"></div>
      </div>`;

    document.body.appendChild(overlay);

    const input = document.getElementById('fortress-mp-input');
    input.focus();

    document.getElementById('fortress-mp-unlock').addEventListener('click', () => {
      const mp = input.value;
      if (!mp) return;

      chrome.runtime.sendMessage({ type: 'UNLOCK_VAULT', masterPassword: mp }, (res) => {
        if (res && res.success) {
          overlay.remove();
          // Now retry the save
          chrome.runtime.sendMessage({
            type: 'SAVE_CREDENTIALS',
            payload: { username, password, domain },
          }, (saveRes) => {
            if (saveRes && saveRes.success) showSavedConfirmation(domain);
          });
        } else {
          const errEl = document.getElementById('fortress-mp-error');
          errEl.textContent = 'Invalid master password';
          errEl.style.display = 'block';
        }
      });
    });

    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') document.getElementById('fortress-mp-unlock').click();
    });

    document.getElementById('fortress-mp-cancel').addEventListener('click', () => overlay.remove());
    overlay.addEventListener('click', (e) => { if (e.target === overlay) overlay.remove(); });
  }

  function showMasterPasswordPromptForAutofill(form, cid) {
    showMasterPasswordPrompt('', '', form.domain);
  }

  function showToast(message, type) {
    const existing = document.getElementById('fortress-toast');
    if (existing) existing.remove();

    const toast = document.createElement('div');
    toast.id = 'fortress-toast';
    const bg = type === 'error' ? FORTRESS_STYLES.danger : FORTRESS_STYLES.success;
    Object.assign(toast.style, {
      position: 'fixed', bottom: '20px', right: '20px', zIndex: '2147483647',
      background: bg, color: '#fff', padding: '12px 20px',
      borderRadius: '8px', fontSize: '13px', fontFamily: FORTRESS_STYLES.font,
      fontWeight: '500', boxShadow: '0 4px 20px rgba(0,0,0,0.4)',
      display: 'flex', alignItems: 'center', gap: '8px',
      animation: 'fortress-slide-in 0.3s ease',
    });
    toast.innerHTML = `<span>${type === 'error' ? '⚠' : '✓'}</span><span>${message}</span>`;

    // Add animation keyframes
    if (!document.getElementById('fortress-keyframes')) {
      const style = document.createElement('style');
      style.id = 'fortress-keyframes';
      style.textContent = `
        @keyframes fortress-slide-in {
          from { transform: translateX(100%); opacity: 0; }
          to { transform: translateX(0); opacity: 1; }
        }`;
      document.head.appendChild(style);
    }

    document.body.appendChild(toast);
    setTimeout(() => { if (toast.parentElement) toast.remove(); }, 4000);
  }

  // ── Start ─────────────────────────────────────────────────

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
