/* ============================================================
   nav.js — Navbar, mobile menu, scroll effects, smoothscroll
   ============================================================ */

document.addEventListener('DOMContentLoaded', () => {

  /* ── Hamburger mobile menu ── */
  const hamburger = document.getElementById('hamburger');
  const navLinks  = document.querySelector('.navbar-nav');

  if (hamburger && navLinks) {
    let menuOpen = false;

    hamburger.addEventListener('click', () => {
      menuOpen = !menuOpen;
      navLinks.style.display = menuOpen ? 'flex' : '';
      navLinks.style.flexDirection = menuOpen ? 'column' : '';
      navLinks.style.position = menuOpen ? 'absolute' : '';
      navLinks.style.top = menuOpen ? '64px' : '';
      navLinks.style.left = menuOpen ? '0' : '';
      navLinks.style.right = menuOpen ? '0' : '';
      navLinks.style.background = menuOpen ? 'rgba(8,8,15,0.97)' : '';
      navLinks.style.padding = menuOpen ? '16px 24px 24px' : '';
      navLinks.style.borderBottom = menuOpen ? '1px solid rgba(139,92,246,0.15)' : '';
      navLinks.style.backdropFilter = menuOpen ? 'blur(24px)' : '';
      navLinks.style.zIndex = menuOpen ? '999' : '';

      // Animate hamburger spans → X
      const spans = hamburger.querySelectorAll('span');
      if (menuOpen) {
        spans[0].style.transform = 'rotate(45deg) translate(5px, 5px)';
        spans[1].style.opacity = '0';
        spans[2].style.transform = 'rotate(-45deg) translate(5px, -5px)';
      } else {
        spans[0].style.transform = '';
        spans[1].style.opacity = '';
        spans[2].style.transform = '';
      }
    });

    // Close menu when link clicked
    document.querySelectorAll('.navbar-nav a').forEach(a => {
      a.addEventListener('click', () => {
        menuOpen = false;
        navLinks.style.display = '';
        const spans = hamburger.querySelectorAll('span');
        spans.forEach(s => s.style.transform = s.style.opacity = '');
      });
    });
  }

  /* ── Active nav link based on scroll position ── */
  const sections = document.querySelectorAll('[id]');
  const navAnchors = document.querySelectorAll('.navbar-nav a');

  const updateActiveLink = () => {
    let current = '';
    sections.forEach(s => {
      if (window.scrollY >= s.offsetTop - 120) current = s.id;
    });
    navAnchors.forEach(a => {
      a.classList.toggle('active', a.getAttribute('href') === `#${current}`);
    });
  };

  window.addEventListener('scroll', updateActiveLink, { passive: true });

  /* ── Intersection Observer for .animate-enter ── */
  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
      }
    });
  }, { threshold: 0.12 });

  document.querySelectorAll('.animate-enter').forEach(el => observer.observe(el));

  /* ── Trigger immediately for items already in view ── */
  requestAnimationFrame(() => {
    document.querySelectorAll('.animate-enter').forEach(el => {
      const rect = el.getBoundingClientRect();
      if (rect.top < window.innerHeight) el.classList.add('visible');
    });
  });
});
