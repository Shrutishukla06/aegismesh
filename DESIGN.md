# AegisMesh dashboard design system

## Product context

AegisMesh is a read-only security operations console for monitoring
distributed agents, signed threat intelligence, policy decisions and
simulation-only mitigation. Operators use it while triaging incidents, so
clarity, scanability, data honesty and fast access to evidence matter more
than decoration. The interface never mutates backend state and never fabricates
missing metrics.

## Incumbent design (baseline before redesign)

- **Shell:** 258px navy sidebar with two-letter code tiles, sticky glass topbar,
  nine flat navigation buttons, hash routing and responsive drawer at 980px.
- **Surfaces:** deep navy radial-gradient background, 14px rounded gradient
  panels, 12px gradient stat cards with colored top borders, subtle glows.
- **Typography:** Segoe UI system stack, 14px body; uppercase tracked eyebrow
  and stat labels, 26px stat values; Cascadia/Consolas monospace for IDs.
- **Color:** navy surfaces with cyan/blue accent, green/amber/red/purple
  semantic badges and chart series.
- **Components:** `Panel`, `StatCard`, `Badge`/`StatusBadge`, tables, SVG line
  and donut charts, bar lists, drawer, key-value lists, compact timelines.
- **Observed gaps:** generic two-letter nav tiles, no sidebar collapse, weak
  page-to-page rhythm, decorative gradients/glows, spinner-only loading states,
  non-interactive charts, uneven empty/attention hierarchy and limited
  keyboard affordances on clickable table rows.

## Redesigned direction — "Operations Grid"

A restrained, instrument-panel aesthetic: midnight charcoal surfaces, flat
layered panels with precise 1px borders, electric blue/cyan signal accents and
operational green/amber/red reserved for state. Information hierarchy is carried
by typography, spacing, alignment and data relationships — not gradients,
glass or glow.

### Tokens

| Token | Value | Use |
|---|---|---|
| `--bg` | `#070a0f` | Application canvas |
| `--bg-sidebar` | `#090d14` | Navigation rail |
| `--bg-panel` | `#0f141d` | Primary surface |
| `--bg-panel-raised` | `#131a25` | Hover/selected surface |
| `--bg-input` | `#0a0f17` | Inputs and code blocks |
| `--border` | `#1c2533` | Standard dividers |
| `--border-strong` | `#2a374a` | Emphasized borders |
| `--text` | `#e8eef7` | Primary text |
| `--text-muted` | `#93a4ba` | Secondary text |
| `--text-dim` | `#66778e` | Labels and metadata |
| `--accent` | `#4cc9f0` | Primary signal / active nav |
| `--accent-strong` | `#1d9bd1` | Interactive accent |
| `--ok` | `#3ddc97` | Healthy / verified / succeeded |
| `--warn` | `#f5b544` | Pending / stale / degraded |
| `--danger` | `#ff6b6b` | Critical / failed / recovery |
| `--info` | `#6ea8fe` | Informational / executing |
| `--radius` | `8px` | Panels and primary surfaces |
| `--radius-sm` | `6px` | Inputs, badges, compact controls |

### Typography and layout

- Sans stack: Inter / Segoe UI Variable / Segoe UI / system-ui. Mono stack:
  Cascadia Code / JetBrains Mono / ui-monospace / Consolas.
- Page title 28px/700, panel title 14px/650, body 13–14px, labels 10.5–11px
  uppercase with 0.08em tracking, data numerals tabular.
- Desktop content max-width 1600px, 24–28px gutters. Sidebar 252px, collapses
  to a 76px icon rail; below 980px it becomes an accessible overlay drawer.
- Panels use flat surfaces, 1px borders and compact headers. Metric tiles use a
  subtle left tone marker rather than thick colored top bars.

### Interaction and accessibility

- Visible `:focus-visible` rings, skip link, keyboard-operable table rows,
  labelled navigation groups, drawer focus handling and Escape close.
- Charts expose `<title>` descriptions and an interactive crosshair tooltip;
  table and drawer states never rely on color alone.
- Skeleton loading states, truthful stale/error banners and empty states.
- Motion is brief (120–180ms) and fully disabled under
  `prefers-reduced-motion: reduce`.
- Polling semantics, endpoints, auth token handling and read-only behavior are
  unchanged. No new runtime dependencies or storage of operator tokens.
