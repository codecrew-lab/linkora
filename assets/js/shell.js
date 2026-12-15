// Shared header and footer, plus the theme toggle. Loaded on every page.
import { icon } from './ui.js';

const page = location.pathname.split('/').pop() || 'index.html';
const current = (href) => (href === page ? ' aria-current="page"' : '');

const logo = `
  <a class="brand" href="index.html" aria-label="LINKORA home">
    <svg class="logo-mark" viewBox="0 0 32 32" aria-hidden="true">
      <rect class="lm-a" x="4" y="4" width="15" height="15" rx="5"/>
      <rect class="lm-b" x="13" y="13" width="15" height="15" rx="5"/>
    </svg>
    <span class="wordmark">LINKORA</span>
  </a>`;

const header = document.querySelector('[data-shell="header"]');
if (header) {
  header.innerHTML = `
    <div class="wrap">
      ${logo}
      <nav class="nav" aria-label="Main">
        <a href="about.html"${current('about.html')}>About</a>
        <a href="privacy.html"${current('privacy.html')}>Privacy</a>
        ${page === 'signup.html' ? '' : '<a class="btn btn-primary header-cta" href="signup.html">Get started</a>'}
        <button class="icon-btn theme-toggle" type="button" aria-label="Switch colour theme">
          ${icon('sun', 'i-sun')}${icon('moon', 'i-moon')}
        </button>
      </nav>
    </div>`;
  header.querySelector('.theme-toggle').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('linkora-theme', next); } catch { /* not saved; still applies now */ }
  });
}

const footer = document.querySelector('[data-shell="footer"]');
if (footer) {
  footer.innerHTML = `
    <div class="wrap footer-grid">
      <div class="footer-brand">
        ${logo}
        <p>Communication without boundaries. Private, end-to-end encrypted conversations with no email or phone number.</p>
      </div>
      <nav aria-label="Product"><h2>Product</h2><a href="signup.html">Create an account</a><a href="signin.html">Sign in</a><a href="app.html">Open my inbox</a></nav>
      <nav aria-label="About"><h2>About</h2><a href="about.html">About LINKORA</a><a href="privacy.html">Privacy</a></nav>
    </div>
    <div class="wrap footer-base"><span>© 2026 LINKORA</span><span>${icon('lock')}End-to-end encrypted</span></div>`;
}

// A soft light follows the pointer across cards.
document.querySelectorAll('.option, .tile, .card, .cta, .faq details').forEach((el) => {
  el.addEventListener('pointermove', (e) => {
    const r = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${e.clientX - r.left}px`);
    el.style.setProperty('--my', `${e.clientY - r.top}px`);
  });
});
