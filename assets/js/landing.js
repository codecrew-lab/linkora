import { registerServiceWorker, wireInstallButtons } from './pwa.js';
import { listIdentities } from './store.js';

registerServiceWorker();
wireInstallButtons();

// Someone who already has a conversation on this device goes straight back to it.
// "?home" (the logo link inside the app) shows this page instead, with a way back in.
try {
  const mine = await listIdentities();
  if (mine.length) {
    if (!new URLSearchParams(location.search).has('home')) {
      location.replace('app.html');
    } else {
      const back = document.createElement('p');
      back.className = 'resume';
      back.innerHTML = '<a class="btn btn-primary btn-lg" href="app.html">Open my conversations</a>';
      document.querySelector('.hero').append(back);
    }
  }
} catch { /* storage unavailable: the page simply stays as it is */ }

// Sections ease in as they scroll into view. Without JavaScript they are simply visible.
const targets = document.querySelectorAll('.section .diagram, .section .section-head, .section .steps li, .pillar, .build-note, .tile, .cta');
if ('IntersectionObserver' in window && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
  const seen = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      e.target.classList.add('in');
      seen.unobserve(e.target);
    }
  }, { rootMargin: '0px 0px -8% 0px' });
  targets.forEach((el, i) => {
    el.classList.add('reveal');
    el.style.transitionDelay = `${(i % 3) * 80}ms`;
    seen.observe(el);
  });
}
