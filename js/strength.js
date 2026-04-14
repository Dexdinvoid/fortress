/* ============================================================
   strength.js — Password strength analysis + meter UI
   ============================================================ */

/* Simplified zxcvbn-style scoring (no dependency) */
function analyzePassword(pwd) {
  if (!pwd || pwd.length === 0) {
    return { score: -1, crackTime: '—', label: 'Enter a password', color: 'var(--text-muted)', feedback: [] };
  }

  let score = 0;
  const feedback = [];
  const checks = {
    hasUpper:   /[A-Z]/.test(pwd),
    hasLower:   /[a-z]/.test(pwd),
    hasDigit:   /[0-9]/.test(pwd),
    hasSymbol:  /[^A-Za-z0-9]/.test(pwd),
    long:       pwd.length >= 12,
    veryLong:   pwd.length >= 16,
    noRepeat:   !/(.)(\1{2,})/.test(pwd),
    noCommon:   !['password','123456','qwerty','abc123','letmein','monkey','dragon','master','12345678','iloveyou'].some(c => pwd.toLowerCase().includes(c)),
    noSeq:      !/(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/.test(pwd.toLowerCase()),
  };

  if (checks.hasUpper)  score++;
  if (checks.hasLower)  score++;
  if (checks.hasDigit)  score++;
  if (checks.hasSymbol) score += 2;
  if (checks.long)      score++;
  if (checks.veryLong)  score++;
  if (checks.noRepeat)  score++;
  if (checks.noCommon)  score++;
  if (checks.noSeq)     score++;

  // Build feedback
  if (!checks.hasUpper)  feedback.push({ ok: false, text: 'Add uppercase letters (A-Z)' });
  else                   feedback.push({ ok: true,  text: 'Contains uppercase letters' });

  if (!checks.hasLower)  feedback.push({ ok: false, text: 'Add lowercase letters (a-z)' });
  if (!checks.hasDigit)  feedback.push({ ok: false, text: 'Include numbers (0-9)' });
  else                   feedback.push({ ok: true,  text: 'Contains numbers' });

  if (!checks.hasSymbol) feedback.push({ ok: false, text: 'Add symbols (!@#$...)' });
  else                   feedback.push({ ok: true,  text: 'Contains symbols' });

  if (!checks.long)      feedback.push({ ok: false, text: 'Use at least 12 characters' });
  else                   feedback.push({ ok: true,  text: `Length: ${pwd.length} chars — good` });

  if (!checks.noCommon)  feedback.push({ ok: false, text: 'Avoid common password patterns' });
  if (!checks.noSeq)     feedback.push({ ok: false, text: 'Avoid sequential patterns (abc, 123)' });
  if (!checks.noRepeat)  feedback.push({ ok: false, text: 'Avoid repeated characters' });
  else                   feedback.push({ ok: true,  text: 'No repeated character sequences' });

  // Normalize score to 0-4
  let normalized;
  if (score <= 2)      normalized = 0;
  else if (score <= 4) normalized = 1;
  else if (score <= 6) normalized = 2;
  else if (score <= 8) normalized = 3;
  else                 normalized = 4;

  // Override for very short or common passwords
  if (pwd.length < 6)  normalized = 0;
  if (!checks.noCommon) normalized = Math.min(normalized, 1);

  const crackTimes = [
    'Instantly',
    '< 1 hour',
    '~ 3 weeks',
    '~ 4 years',
    'Centuries+'
  ];

  const labels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  const colors = ['var(--danger)', '#F97316', '#EAB308', '#84CC16', 'var(--success)'];

  return {
    score: normalized,
    crackTime: crackTimes[normalized],
    label: labels[normalized],
    color: colors[normalized],
    feedback: feedback.slice(0, 5)
  };
}

/* ── Landing page strength widget ── */
document.addEventListener('DOMContentLoaded', () => {
  const input     = document.getElementById('strength-input');
  const bar       = document.getElementById('strength-bar');
  const crackEl   = document.getElementById('crack-time');
  const labelEl   = document.getElementById('strength-label');
  const feedbackEl= document.getElementById('strength-feedback');
  const toggle    = document.getElementById('toggle-strength-vis');

  if (!input) return;

  // Show/hide password
  if (toggle) {
    toggle.addEventListener('click', () => {
      input.type = input.type === 'password' ? 'text' : 'password';
      toggle.title = input.type === 'password' ? 'Show password' : 'Hide password';
    });
  }

  input.addEventListener('input', () => updateStrengthUI(input.value));

  function updateStrengthUI(value) {
    const result = analyzePassword(value);
    updateSegments(result.score, 'seg');

    if (crackEl) {
      crackEl.textContent = result.crackTime;
      crackEl.style.color = result.color;
    }

    if (labelEl) {
      if (result.score === -1) {
        labelEl.textContent = 'Enter a password to analyze';
        labelEl.style.color = 'var(--text-muted)';
      } else {
        labelEl.textContent = result.label;
        labelEl.style.color = result.color;
      }
    }

    if (feedbackEl && result.score > -1) {
      feedbackEl.innerHTML = result.feedback
        .map(f => `<li><span class="${f.ok ? 'check' : 'cross'}">${f.ok ? '✓' : '✕'}</span> ${f.text}</li>`)
        .join('');
    } else if (feedbackEl) {
      feedbackEl.innerHTML = '<li><span class="cross">✕</span> Enter a password to see analysis</li>';
    }
  }
});

/* ── Registration strength meter ── */
function checkRegisterStrength(value) {
  const result = analyzePassword(value);
  updateSegments(result.score, 'r-seg');

  const label = document.getElementById('reg-strength-label');
  if (label) {
    label.textContent = value ? `Strength: ${result.label}` : 'Strength: Not set';
    label.style.color = result.color;
  }
}

/* ── Shared segment updater ── */
function updateSegments(score, prefix) {
  for (let i = 0; i < 5; i++) {
    const seg = document.getElementById(`${prefix}-${i}`);
    if (!seg) continue;

    // Remove old active classes
    seg.className = 'strength-segment';

    if (score > -1 && i <= score) {
      seg.classList.add(`active-${score}`);
    }
  }
}

/* ── Password Generator strength ── */
function updateGenStrength(pwd) {
  const result = analyzePassword(pwd);
  updateSegments(result.score, 'gs');
}

window.analyzePassword = analyzePassword;
window.checkRegisterStrength = checkRegisterStrength;
window.updateGenStrength = updateGenStrength;
