import { registerServiceWorker, wireInstallButtons } from './pwa.js';

registerServiceWorker();
wireInstallButtons();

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
