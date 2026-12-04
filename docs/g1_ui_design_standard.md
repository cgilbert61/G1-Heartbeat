# G1 Institutional UI Design Standard

**G1163RT Security Labs · Control Plane Visual Language & UI Specification (`v1.0`)**

This document defines the canonical user interface architecture, color tokens, typography, navigation chrome, and security invariants shared across all G1 security modules (**G1-Docket**, **G1-Manifest**, **G1-Warrant**, and **G1-Heartbeat**). Every G1 product GUI must mirror this standard so operators and auditors experience a single cohesive institutional control plane.

---

## 1. Design Philosophy

1. **Institutional Restraint (Zero Candy/Neon UI)**: Avoid saturated marketing gradients, neon accents, or bright primary button fills. Use crisp slate surfaces (`#f7f9fb` / `#ffffff` in Light Mode; `#020617` / `#0f172a` in Dark Mode), restrained `#1e293b` primary actions, and low-saturation tinted semantic badges.
2. **Light Mode Default + WCAG 2.1 Level AA / Section 508 Dark Mode**: Every console defaults to the crisp institutional light palette and ships a zero-flash `theme-init.js` + header `Dark / Light` toggle (`html.dark`, persisted in `localStorage`) meeting WCAG 2.1 Level AA contrast ratios.
3. **Self-Contained & Air-Gap Safe**: Consoles embedded in single static binaries (such as G1 Heartbeat via `//go:embed`) must have **zero external CDN dependencies** (no remote CSS/JS/font fetches required to function).
4. **Honest Telemetry & Security-First Presentation**: Never disguise polling as real-time push, never silently merge distinct security signal classes, never echo stored secrets in UI or API responses, and never ship third-party vendor logos (use nominative text only: *"Works with \<Vendor\>"*).

---

## 2. Canonical Color & Surface Token Map

### Light Mode (Default — Harmonized with G1-Docket, G1-Manifest & G1-Warrant)

| Token | Hex / Value | Usage |
| :--- | :--- | :--- |
| `--bg-canvas` | `#f7f9fb` | Page background canvas |
| `--bg-surface` | `#ffffff` | Control plane header, cards, tables, modals |
| `--bg-subtle` | `#f1f5f9` | Table headers, neutral pill backgrounds, nav counters |
| `--border-subtle` | `#e2e8f0` | Card borders, row dividers, KPI strip dividers |
| `--border-strong` | `#cbd5e1` | Form controls, secondary button borders |
| `--text-primary` | `#0f172a` | Primary headings, body text, values |
| `--text-secondary` | `#334155` | Card titles, secondary labels |
| `--text-muted` | `#64748b` | Uppercase metadata labels, timestamps, hints |
| `--btn-primary-bg` | `#1e293b` (`#0f172a` hover) | Primary institutional action buttons (`#ffffff` text) |
| `--btn-danger-*` | `#ffffff` bg / `#fecaca` border / `#991b1b` text | Destructive / emergency freeze actions (`#fef2f2` hover) |
| `--nav-active-border` | `#0f172a` | Active bottom border on primary numbered tabs |

### Dark Mode (`html.dark` — WCAG 2.1 Level AA / Section 508)

| Token | Hex / Value | Usage |
| :--- | :--- | :--- |
| `--bg-canvas` | `#020617` | Page background canvas |
| `--bg-surface` | `#0f172a` | Control plane header, cards, modals |
| `--bg-subtle` | `#131c31` | Table headers, recessed panels |
| `--bg-hover` | `#1e293b` | Row hover, secondary pill fills |
| `--border-subtle` | `#1e293b` | Card borders, dividers |
| `--border-strong` | `#334155` | Form inputs, secondary buttons |
| `--text-primary` | `#f8fafc` | Primary headings, values |
| `--text-secondary` | `#e2e8f0` | Body & table content |
| `--text-muted` | `#94a3b8` | Metadata & uppercase labels |
| `--btn-primary-bg` | `#e2e8f0` (`#ffffff` hover) | High-contrast primary buttons (`#0f172a` text) |
| `--nav-active-border` | `#38bdf8` | Active tab bottom border & form focus ring |

### Low-Saturation Semantic Badges

| Semantic Class | Light Mode (bg / border / text) | Dark Mode (bg / border / text) | Typical Meaning |
| :--- | :--- | :--- | :--- |
| `badge-ok` | `#ecfdf5` / `#a7f3d0` / `#065f46` | `rgba(6,78,59,0.42)` / `#059669` / `#6ee7b7` | `OPERATIONAL`, `FRESH`, `ACTIVE`, `idp_presence`, `VERIFIED` |
| `badge-warn` | `#fffbeb` / `#fde68a` / `#92400e` | `rgba(120,53,15,0.42)` / `#d97706` / `#fcd34d` | `POLLING`, pending quorum, legal/preview advisories |
| `badge-err` | `#fef2f2` / `#fecaca` / `#991b1b` | `rgba(127,29,29,0.45)` / `#dc2626` / `#fca5a5` | `REVOKED`, `STALE`, `died_heartbeat_loss`, `TAMPERED` |
| `badge-vault` | `#eef2ff` / `#c7d2fe` / `#3730a3` | `rgba(49,46,129,0.42)` / `#6366f1` / `#c7d2fe` | `privileged_vault_session` (explicitly distinct from `idp_presence`) |
| `badge` (neutral) | `#f1f5f9` / `#cbd5e1` / `#1e293b` | `#1e293b` / `#334155` / `#e2e8f0` | Phase labels, transport metadata, standing class tags |

---

## 3. Typography & Numeric Precision

- **UI Sans**: `Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif` (13px base, `1.45` line-height).
- **Monospace**: `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` — mandatory for all IDs (`grant_id`, `delegation_id`, `key_id`), SHA-256 hashes, Ed25519 signatures, scopes, and `env://` references.
- **Tabular Numerals (`.tabular-nums`)**: Mandatory (`font-variant-numeric: tabular-nums`) on all KPI tiles, TTL countdowns, sequence numbers, and latency counters so live refreshes never cause horizontal jitter.

---

## 4. Standard 3-Row Control Plane Header Chrome

Every G1 module implements the exact 3-row institutional header:

1. **Row 1 — Brand & 4-KPI Executive Telemetry Strip**:
   - **Left**: `34×34px` rounded G1 Logo mark (`g1-logo.jpg`), bold uppercase module name (`G1-HEARTBEAT`), micro-label (`G1163RT SECURITY LABS · CONTROL PLANE`), and live status pill (`● OPERATIONAL`).
   - **Right**: Contiguous bordered 4-tile KPI strip (`kpi-strip`) displaying high-level real-time operational counts.
2. **Row 2 — Operational Utility & Control Bar**:
   - **Left**: Cryptographic key/witness pill, external evidence sink count, and key failure/death counters.
   - **Right**: `Dark / Light` theme toggle, authenticated operator identity & RBAC role pill, `Refresh`, restrained crimson emergency stop button (`Emergency Kill All Grants`), and `Sign Out`.
3. **Row 3 — Numbered Primary Navigation Tabs (`1.` through `5.`)**:
   - Left-aligned numbered tabs (`1. ...` through `5. ...`) with inline `.nav-count` badges and bottom-border active indicator.
   - Right-aligned runtime invariant badge (e.g., `● SINGLE STATIC BINARY · ZERO SIDECARS · APACHE 2.0`).

---

## 5. Security & Nominative Branding Invariants in the UI

- **Authenticated Control Plane**: Unauthenticated sessions present the G1 RBAC login modal (`401` enforced on all `/v1/*` operational endpoints).
- **Write-Only Secret Fields**: Secret references (`env://VAR_NAME`) are accepted on write and displayed strictly as boolean indicators (`env:// configured (write-only)`), never echoed back.
- **Zero Vendor Logos**: Third-party identity and PAM platforms are referenced nominatively (*"Works with Okta"*, *"Works with Microsoft Entra ID"*, etc.) with zero third-party logos shipped in static assets.
