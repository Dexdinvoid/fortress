/* ============================================================
   counters.js — Animated count-up on IntersectionObserver
   ============================================================ */

function animateCounter(el, target, duration = 2200, suffix = '', prefix = '') {
  const start = performance.now();
  const isDecimal = target !== Math.floor(target);

  const step = (now) => {
    const elapsed = now - start;
    const progress = Math.min(elapsed / duration, 1);

    // Ease-out cubic
    const eased = 1 - Math.pow(1 - progress, 3);
    const current = eased * target;

    let display;
    if (isDecimal) {
      display = current.toFixed(1);
    } else if (target >= 1_000_000) {
      display = current >= 1_000_000
        ? (current / 1_000_000).toFixed(2) + 'M'
        : Math.floor(current).toLocaleString();

      // For 1,547,293 style — show full number
      if (target < 10_000_000) {
        display = Math.floor(current).toLocaleString();
      }
    } else if (target >= 1000) {
      display = Math.floor(current).toLocaleString();
    } else {
      display = parseFloat(current.toFixed(1));
    }

    el.textContent = prefix + display + suffix;

    if (progress < 1) {
      requestAnimationFrame(step);
    } else {
      // Final value
      if (target >= 1_000_000 && target < 10_000_000) {
        el.textContent = prefix + target.toLocaleString() + suffix;
      } else if (target >= 1000) {
        el.textContent = prefix + target.toLocaleString() + suffix;
      } else {
        el.textContent = prefix + target + suffix;
      }
    }
  };

  requestAnimationFrame(step);
}

document.addEventListener('DOMContentLoaded', () => {
  const counterEls = document.querySelectorAll('[data-counter]');

  if (!counterEls.length) return;

  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting && !entry.target.dataset.animated) {
        entry.target.dataset.animated = 'true';
        const raw    = parseFloat(entry.target.dataset.counter);
        const suffix = entry.target.dataset.suffix || '';
        const prefix = entry.target.dataset.prefix || '';

        // If data-counter is like "685" meaning "68.5%"
        let target = raw;
        if (suffix === '%' && raw > 100) {
          // stored as 685 → display as 68.5%
          target = raw / 10;
          animateCounter(entry.target, target, 2000, suffix, prefix);
        } else if (suffix === 'B' && raw === 102) {
          animateCounter(entry.target, 10.2, 2200, 'B', prefix);
        } else {
          animateCounter(entry.target, target, 2200, suffix, prefix);
        }
      }
    });
  }, { threshold: 0.3 });

  counterEls.forEach(el => observer.observe(el));
});
