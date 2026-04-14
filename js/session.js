/* ============================================================
   session.js — Auth Guard & Session Management
   Manages login sessions, master key in memory, and page guards.
   ============================================================ */

const FortressSession = (() => {
  const SESSION_KEY = 'fortress_session';

  /**
   * Create a session after successful login.
   * Stores email in sessionStorage (cleared on tab close).
   * Master password kept ONLY in memory via closure.
   */
  let _masterPassword = null;
  let _userEmail = null;

  function createSession(email, masterPassword) {
    _masterPassword = masterPassword;
    _userEmail = email.toLowerCase().trim();
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({
      email: _userEmail,
      loginAt: Date.now()
    }));
  }

  /**
   * Get current session info.
   * @returns {{ email: string, loginAt: number } | null}
   */
  function getSession() {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    try {
      const session = JSON.parse(raw);
      if (_userEmail && _userEmail === session.email) {
        return session;
      }
      // Session exists but master key was lost (page refresh)
      return { ...session, needsReauth: true };
    } catch {
      return null;
    }
  }

  /**
   * Check if user is logged in with master key available.
   */
  function isAuthenticated() {
    return !!_masterPassword && !!getSession();
  }

  /**
   * Get the master password (in-memory only).
   */
  function getMasterPassword() {
    return _masterPassword;
  }

  /**
   * Get logged-in user email.
   */
  function getUserEmail() {
    const session = getSession();
    return session ? session.email : _userEmail;
  }

  /**
   * Restore session after page navigation.
   * If session exists but master key lost, prompt re-auth.
   */
  function restoreSession(masterPassword) {
    const session = getSession();
    if (session) {
      _userEmail = session.email;
      _masterPassword = masterPassword;
    }
  }

  /**
   * Destroy session and clear master key from memory.
   */
  function logout() {
    _masterPassword = null;
    _userEmail = null;
    sessionStorage.removeItem(SESSION_KEY);
    window.location.href = 'auth.html';
  }

  /**
   * Guard function — redirect to auth if not logged in.
   * Call this at the top of every dashboard page.
   */
  function guard() {
    const session = getSession();
    if (!session) {
      window.location.href = 'auth.html';
      return false;
    }
    if (session.needsReauth && !_masterPassword) {
      // Show re-auth modal instead of full redirect
      showReauthModal();
      return false;
    }
    return true;
  }

  /**
   * Show re-authentication modal for master password.
   */
  function showReauthModal() {
    // Remove existing modal if any
    const existing = document.getElementById('reauth-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'reauth-overlay';
    overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.85);backdrop-filter:blur(20px);z-index:9999;display:flex;align-items:center;justify-content:center;';

    overlay.innerHTML = `
      <div style="background:var(--bg-elevated,#1a1a2e);border:1px solid rgba(123,63,228,0.3);border-radius:16px;padding:32px;max-width:400px;width:90%;text-align:center;">
        <div style="font-size:48px;margin-bottom:16px;">🔒</div>
        <h3 style="color:#fff;margin-bottom:8px;">Session Locked</h3>
        <p style="color:#aaa;font-size:14px;margin-bottom:20px;">Enter your master password to unlock your vault</p>
        <input type="password" id="reauth-password" placeholder="Master password" 
          style="width:100%;padding:12px 16px;background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);border-radius:8px;color:#fff;font-size:14px;margin-bottom:16px;outline:none;box-sizing:border-box;"
        >
        <div style="display:flex;gap:8px;">
          <button id="reauth-unlock" style="flex:1;padding:12px;background:linear-gradient(135deg,#6d28d9,#7b3fe4);border:none;border-radius:8px;color:#fff;cursor:pointer;font-weight:600;">Unlock</button>
          <button id="reauth-logout" style="padding:12px 20px;background:transparent;border:1px solid rgba(255,255,255,0.1);border-radius:8px;color:#aaa;cursor:pointer;">Logout</button>
        </div>
        <div id="reauth-error" style="color:#ef4444;font-size:12px;margin-top:12px;display:none;"></div>
      </div>
    `;

    document.body.appendChild(overlay);

    const input = document.getElementById('reauth-password');
    const unlockBtn = document.getElementById('reauth-unlock');
    const logoutBtn = document.getElementById('reauth-logout');
    const errorMsg = document.getElementById('reauth-error');

    input.focus();

    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') unlockBtn.click();
    });

    unlockBtn.addEventListener('click', async () => {
      const pwd = input.value;
      if (!pwd) return;

      unlockBtn.textContent = '⟳ Verifying...';
      unlockBtn.disabled = true;

      const session = getSession();
      const valid = await FortressDB.verifyUser(session.email, pwd);

      if (valid) {
        _masterPassword = pwd;
        _userEmail = session.email;
        overlay.remove();
        // Re-initialize the page
        if (window._onSessionRestored) window._onSessionRestored();
      } else {
        errorMsg.textContent = 'Incorrect password';
        errorMsg.style.display = 'block';
        unlockBtn.textContent = 'Unlock';
        unlockBtn.disabled = false;
        input.value = '';
        input.focus();
      }
    });

    logoutBtn.addEventListener('click', () => {
      overlay.remove();
      logout();
    });
  }

  /**
   * Update the sidebar with real user info.
   */
  async function updateSidebar() {
    const email = getUserEmail();
    if (!email) return;

    const user = await FortressDB.getUser(email);
    if (!user) return;

    // Update avatar
    const avatar = document.querySelector('.avatar');
    if (avatar) {
      const initials = email.substring(0, 2).toUpperCase();
      avatar.textContent = initials;
    }

    // Update name/email displays
    const nameEl = document.querySelector('.sidebar-user div:nth-child(2) div:first-child');
    const emailEl = document.querySelector('.sidebar-user div:nth-child(2) div:last-child');
    if (nameEl) nameEl.textContent = email.split('@')[0];
    if (emailEl) emailEl.textContent = email;

    // Add logout button
    const sidebar = document.querySelector('.sidebar-footer');
    if (sidebar && !document.getElementById('logout-btn')) {
      const logoutLink = document.createElement('div');
      logoutLink.style.cssText = 'margin-top:8px;';
      logoutLink.innerHTML = `
        <button id="logout-btn" onclick="FortressSession.logout()" 
          style="background:transparent;border:1px solid rgba(239,68,68,0.3);border-radius:8px;color:#ef4444;padding:6px 16px;font-size:12px;cursor:pointer;width:100%;font-family:inherit;"
        >🚪 Logout</button>
      `;
      sidebar.appendChild(logoutLink);
    }
  }

  return {
    createSession,
    getSession,
    isAuthenticated,
    getMasterPassword,
    getUserEmail,
    restoreSession,
    logout,
    guard,
    showReauthModal,
    updateSidebar
  };
})();

window.FortressSession = FortressSession;
