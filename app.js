/* =============================================
   TENNISPRO — app.js (shared across all pages)
   ============================================= */

/* ---- CUSTOM CURSOR ---- */
(function() {
  const cursor = document.querySelector('.cursor');
  const ring   = document.querySelector('.cursor-ring');
  if (!cursor || !ring) return;

  let mx=0, my=0, rx=0, ry=0;

  document.addEventListener('mousemove', e => {
    mx = e.clientX; my = e.clientY;
    cursor.style.left = mx + 'px';
    cursor.style.top  = my + 'px';
  });

  function animateRing() {
    rx += (mx - rx) * 0.13;
    ry += (my - ry) * 0.13;
    ring.style.left = rx + 'px';
    ring.style.top  = ry + 'px';
    requestAnimationFrame(animateRing);
  }
  animateRing();

  // Hide on mobile
  if ('ontouchstart' in window) {
    cursor.style.display = 'none';
    ring.style.display   = 'none';
    document.body.style.cursor = 'auto';
    document.querySelectorAll('*').forEach(el => el.style.cursor = '');
  }
})();

/* ---- NAVBAR SCROLL ---- */
(function() {
  const nav = document.getElementById('navbar');
  if (!nav) return;
  const onScroll = () => nav.classList.toggle('scrolled', window.scrollY > 40);
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();
})();

/* ---- SCROLL REVEAL ---- */
(function() {
  const els = document.querySelectorAll('[data-reveal]');
  if (!els.length) return;

  const io = new IntersectionObserver(entries => {
    entries.forEach(entry => {
      if (!entry.isIntersecting) return;
      const el    = entry.target;
      const delay = (parseInt(el.dataset.revealDelay) || 0) * 90;
      setTimeout(() => el.classList.add('revealed'), delay);
      io.unobserve(el);
    });
  }, { threshold: 0.12 });

  els.forEach(el => io.observe(el));
})();

/* ---- ACTIVE NAV LINK (home page scroll) ---- */
(function() {
  const links = document.querySelectorAll('.nav-links a');
  const sections = Array.from(document.querySelectorAll('section[id], div[id]'));
  if (!sections.length) return;

  window.addEventListener('scroll', () => {
    let current = '';
    sections.forEach(s => {
      if (window.scrollY >= s.offsetTop - 140) current = s.id;
    });
    links.forEach(a => {
      const href = a.getAttribute('href');
      const onPage = href && href.includes('#' + current);
      // Only update active if we're on a single-page layout
      if (sections.length > 1) {
        a.classList.toggle('active', onPage);
      }
    });
  }, { passive: true });
})();
