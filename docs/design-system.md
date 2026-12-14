# Design system

All values live in `assets/css/tokens.css`. Components never use raw colours or sizes.

- **Palette, dark (default):** midnight navy `#090d18`, surfaces `#111729` / `#171e35`,
  purple accent `#6a56e8` (solid) and `#9788f8` (text), soft silver text `#eceef7`.
- **Palette, light:** warm white `#faf8f4`, white surfaces, indigo accent `#5546cf`.
- **Type:** system UI stack (Segoe UI Variable, SF Pro), no web fonts, so nothing is
  fetched from a third party. Mono stack for codes, safety numbers and fingerprints.
- **Spacing:** 4, 8, 12, 16, 24, 32, 48, 72, 112.
- **Radii:** 8 (controls), 12 (inputs, buttons), 18 (cards, sheets), pill.
- **Motion:** 140 ms for state changes, 320 ms for entrances; disabled under
  `prefers-reduced-motion`.
- **Components** (`app.css`, `chat.css`): buttons, inputs, segmented control, code box,
  notices, cards, toasts, avatars, conversation rows, bubbles, voice player, menu, sheets,
  toggles, tags.
- **Icons:** one sprite, `assets/img/icons.svg`, 1.6 px stroke on a 24 grid.
- **Security headers:** every page ships a strict Content-Security-Policy: no inline
  script or style, connections only to the same origin and `*.supabase.co`.
