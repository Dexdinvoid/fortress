/**
 * utils/detector.js — Login form detection heuristics.
 *
 * Finds password fields and their associated username/email inputs
 * on any website. Handles standard HTML forms, SPAs with dynamic
 * rendering, and multi-step login flows.
 */

/** Selectors for username/email fields, ordered by specificity. */
const USERNAME_SELECTORS = [
  'input[autocomplete="username"]',
  'input[autocomplete="email"]',
  'input[type="email"]',
  'input[name*="user" i]',
  'input[name*="email" i]',
  'input[name*="login" i]',
  'input[id*="user" i]',
  'input[id*="email" i]',
  'input[id*="login" i]',
  'input[name*="name" i]',
  'input[placeholder*="email" i]',
  'input[placeholder*="user" i]',
  'input[type="text"]',
];

/** Domains to never capture credentials from (own app). */
const BLOCKED_DOMAINS = [
  'localhost',
  '127.0.0.1',
];

/**
 * Detect a login form on the current page.
 *
 * @returns Object with detected elements, or null if no login form found.
 */
function detectLoginForm() {
  const domain = window.location.hostname;

  // Never capture on our own app
  if (BLOCKED_DOMAINS.some(d => domain === d || domain.endsWith('.' + d))) {
    return null;
  }

  // Find password fields
  const passwordFields = document.querySelectorAll(
    'input[type="password"]:not([aria-hidden="true"])'
  );

  if (passwordFields.length === 0) return null;

  // Use the first visible password field
  const passwordEl = Array.from(passwordFields).find(el => {
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  });

  if (!passwordEl) return null;

  // Find the associated username/email field
  const usernameEl = findUsernameField(passwordEl);

  // Find the parent form (if any)
  const formEl = passwordEl.closest('form');

  return {
    usernameEl: usernameEl,
    passwordEl: passwordEl,
    formEl: formEl,
    domain: domain,
  };
}

/**
 * Find the username/email field associated with a password field.
 *
 * Strategy: Look within the same form first, then fall back to
 * document-level search. Prefer fields that appear before the
 * password field in DOM order.
 *
 * @param passwordEl - The detected password input element.
 * @returns The username input element, or null.
 */
function findUsernameField(passwordEl) {
  const scope = passwordEl.closest('form') || document;

  for (const selector of USERNAME_SELECTORS) {
    const candidates = scope.querySelectorAll(selector);
    for (const el of candidates) {
      // Must be visible
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;

      // Must not be the password field itself
      if (el === passwordEl) continue;

      // Must not be a hidden/password type
      if (el.type === 'password' || el.type === 'hidden') continue;

      return el;
    }
  }

  return null;
}

/**
 * Observe DOM for dynamically added login forms (SPAs).
 *
 * @param callback - Called with detected form info when a new form appears.
 */
function observeForLoginForms(callback) {
  let debounceTimer = null;

  const observer = new MutationObserver(() => {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      const result = detectLoginForm();
      if (result) {
        callback(result);
        observer.disconnect();
      }
    }, 500);
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
  });

  // Stop observing after 30 seconds
  setTimeout(() => observer.disconnect(), 30000);
}

/**
 * Intercept form submission to capture credentials.
 *
 * Listens for both native form submit and programmatic submit calls.
 *
 * @param formEl - The form element to intercept.
 * @param usernameEl - The username input element.
 * @param passwordEl - The password input element.
 * @param onCapture - Called with { username, password, domain }.
 */
function interceptFormSubmit(formEl, usernameEl, passwordEl, onCapture) {
  const captureAndNotify = () => {
    const username = usernameEl ? usernameEl.value : '';
    const password = passwordEl.value;

    if (!password) return; // Empty password — skip

    onCapture({
      username: username,
      password: password,
      domain: window.location.hostname,
    });
  };

  if (formEl) {
    formEl.addEventListener('submit', (e) => {
      captureAndNotify();
    }, { capture: true });
  }

  // Also intercept Enter key on password field
  passwordEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      captureAndNotify();
    }
  });

  // Intercept click on submit buttons
  const submitBtns = (formEl || document).querySelectorAll(
    'button[type="submit"], input[type="submit"], button:not([type])'
  );
  submitBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      setTimeout(captureAndNotify, 50);
    }, { capture: true });
  });
}
