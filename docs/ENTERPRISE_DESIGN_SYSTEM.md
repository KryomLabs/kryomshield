# Enterprise Design System

Premium Pro Ultra redesign (visual layer only; verified auth in
`platform.js` untouched). Tokens (`platform.css`): midnight navy
`--bg-0 #05070d` / `--bg-1 #070b14`, layered panels
`#0c1424/#101c33/#0a1120`, electric blue `--accent #2f7bff`, cyan
`#22c8e5`, restrained violet `#6d5fd3`; red/amber strictly for risk
with text labels. Typography/spacing/radius/elevation scales are
tokenized; components include branded sidebar with active-screen
indicator, top command bar, breadcrumbs, status bar (API/data-state/
environment), metric tables, risk indicators, chips/badges,
confirmation dialogs (native confirm on guarded actions), and
loading/empty/error states. Semantic landmarks, `aria-current`,
`:focus-visible`, `prefers-reduced-motion`, and breakpoints at
1100px/820px. No gradients-as-decoration, glassmorphism, or glow
stacking; density is Bloomberg-style tables/lists.
