# MateSec Web Console Design System & Component Specification

This document defines the permanent visual, architectural, internationalization, and Element Plus componentization conventions for `web/`. All future console features and refactors should follow these rules.

## 1. Tech Stack Contract

| Layer | Standard | Notes |
| --- | --- | --- |
| Framework | Vue `3.5+` (`<script setup lang="ts">`) | Composition API only |
| Build Tool | Vite `8+` (`@vitejs/plugin-vue`) | Target fast ESM bundling |
| Styling | Tailwind CSS `v4` (`@tailwindcss/vite`) | Zero legacy PostCSS / Tailwind v3 config |
| UI Library | Element Plus `2.14+` & `@element-plus/icons-vue` | Primary primitive for every interactive control and container |
| Charts | ECharts `6+` | Dispose on unmount; resize cleanly on viewport changes |
| Type Checking | TypeScript `7+` (`strict: true`) | Zero errors via `npx tsc --noEmit` |

## 2. Visual Direction: Deep SOC Marine & Sentinel Porcelain

- **Default Theme**: `dark` (**Deep SOC Marine**) when `localStorage["matesec.theme"]` is unset, providing high-contrast operational depth for long-running security monitoring.
- **Alternate Theme**: `light` (**Sentinel Porcelain**) and `system` are switched live via `ThemeSwitcher.vue`.
- **Core Palette Tokens (`src/theme/tokens.css`)**:
  - Canvas: `--bg-canvas` (`#070d19` dark / `#f4f6f9` light)
  - Surface: `--bg-surface` (`#0d1526` dark / `#ffffff` light)
  - Subtle Fill: `--bg-subtle` (`#131f35` dark / `#eceff4` light)
  - Hairline Border: `--border-hairline` (`#1c2c47` dark / `#dce2eb` light)
  - Primary Accent (Cobalt Signal): `--accent` (`#2563eb` dark / `#1d4ed8` light), `--accent-text` (`#60a5fa` dark / `#1d4ed8` light)
- **Severity Palette**:
  - Critical: `--sev-critical` (`#ef4444` / `#dc2626`)
  - High: `--sev-high` (`#f97316` / `#ea580c`)
  - Medium: `--sev-medium` (`#f59e0b` / `#d97706`)
  - Low: `--sev-low` (`#3b82f6` / `#2563eb`)
- **Typography & Layout Rhythm**:
  - Primary font: `Inter` + platform CJK/Arabic/Devanagari fallbacks.
  - Use `tabular-nums` for every metric, timestamp, latency, and risk score.
  - Reserve monospace (`.font-mono-tech`) strictly for paths, rule IDs, digests, session IDs, and ETag hashes.
  - Full-width `60px` top `<el-header>` spanning above the left `<el-aside>` (`228px` desktop) so top hairline dividers can never misalign.
  - Unified `32px` height for all top-bar controls (`SimulateDrillButton`, `LocaleSwitcher`, `ThemeSwitcher`).

## 3. Mandatory Element Plus Component Mapping

Always build UI units with Element Plus components instead of hand-rolling native inputs, cards, lists, or tables:

| UI Role | Element Plus Component | Repo Wrapper / Usage |
| --- | --- | --- |
| App Shell | `el-container`, `el-header`, `el-aside`, `el-main` | `components/layout/AppShell.vue` |
| Top & Side Navigation | `el-menu`, `el-menu-item-group`, `el-menu-item` | `TopNavBar.vue`, `SidebarNav.vue` |
| Sub-View Tabs | `el-tabs`, `el-tab-pane` | `EventInspectorPanel.vue` (inside `el-drawer`), `IncidentHeroHeader.vue` |
| Slide-Over Drawer | `el-drawer` | `EventInspectorPanel.vue`, mobile navigation in `AppShell.vue` |
| Breadcrumbs | `el-breadcrumb`, `el-breadcrumb-item` | `IncidentHeroHeader.vue` |
| Content Cards | `el-card shadow="never"` | `SectionPanel.vue` and domain cards |
| Data Tables & Paging | `el-table`, `el-table-column`, `el-pagination` | `EventsTableCard.vue`, `RecentEventsCard.vue`, `BundleHistoryCard.vue`, `FleetNodesCard.vue` |
| Key-Value Details | `el-descriptions`, `el-descriptions-item` | `EventInspectorPanel.vue`, `IncidentSummaryCard.vue` |
| Chronology / Audit | `el-timeline`, `el-timeline-item` | `EventTimelineCard.vue`, `AuditTrailCard.vue` |
| Severity & Status | `el-tag` | `SeverityTag.vue`, action tags |
| Empty States | `el-empty` | Empty `el-drawer` inspector & empty incident views |
| Progress / Health | `el-progress` | `OverviewAnalyticsRow.vue` |
| Toolbar Controls | `el-button`, `el-dropdown`, `el-segmented`, `el-tooltip` | `components/controls/*` |
| Form Inputs & Filters | `el-input`, `el-select`, `el-checkbox-group`, `el-checkbox` | `EventFilterBar.vue`, `ResponsePlaybookCard.vue`, `PolicyReloadCard.vue`, `ContainmentCard.vue` |
| Alerts & Feedback | `el-alert` | `FeedbackBanner.vue` (with RTL close-button offset rule) |

## 4. Directory Layering

```text
web/src/
├── theme/tokens.css              # Design tokens, severity vars, Element Plus overrides
├── utils/security.ts             # Pure severity, risk-score, posture, and trend helpers
├── i18n/                         # 12-locale dictionary, Element Plus locale map, Intl helpers
├── composables/useTheme.ts       # Theme state (default: dark)
├── transport/adapter.ts          # Unified Tauri IPC & HTTP/REST control plane adapter
├── components/
│   ├── brand/                    # MateSecLogo.vue (Hex-Gate M geometric mark & lockup)
│   ├── common/                   # SectionPanel.vue, SeverityTag.vue, FeedbackBanner.vue
│   ├── controls/                 # SimulateDrillButton.vue, LocaleSwitcher.vue, ThemeSwitcher.vue
│   ├── layout/                   # AppShell.vue, TopNavBar.vue, HeaderToolbar.vue, sidebar/*
│   ├── overview/                 # KpiMetricGrid, GatewaySituationCard, TopThreatsDonutCard,
│   │                             # AiCopilotCard, OverviewAnalyticsRow, RecentEventsCard
│   ├── events/                   # EventSeverityStrip, EventFilterBar, EventsTableCard, EventInspectorPanel
│   ├── incident/                 # IncidentHeroHeader, IncidentSummaryCard, AttackRelationshipGraph,
│   │                             # ResponsePlaybookCard, AnalystNotesCard, EventTimelineCard, AuditTrailCard
│   └── policy/                   # PolicyReloadCard, ContainmentCard, BundleHistoryCard, FleetNodesCard
│   └── agents/                   # ExpertsPanel, ExpertEditorDrawer, ModelsPanel, ProviderEditorDrawer, HarnessPanel, McpSlmPanel, McpServerDrawer, VendorConnectorsPanel, VendorConnectorDrawer
└── views/                        # OverviewView, EventsView, IncidentDetailView, AgentStudioView, PolicyView
```

## 5. Internationalization & Scenario Copy Rules

1. **One File per Language**: Every supported locale lives in its own typed file under `src/i18n/locales/<locale>.ts` (`zh-CN.ts`, `zh-TW.ts`, `en.ts`, `ja.ts`, `ko.ts`, `es.ts`, `fr.ts`, `de.ts`, `pt-BR.ts`, `ru.ts`, `ar.ts`, `hi.ts`), aggregated by `src/i18n/locales/index.ts`. Do not combine multiple languages into a single monolithic file.
2. **12-Language Parity**: Every UI string must exist in `src/i18n/types.ts` (`Messages`) and in all 12 per-locale files. Zero hardcoded English in templates.
2. **Real-World Scenario Language**: Prefer clear, operational wording over literal translation or obscure internal jargon. Never leak raw exception strings (such as `TypeError: Failed to fetch`) into user-facing alerts.
3. **Reactive Feedback Toasts**: Store feedback as `{ tone, key, params }` so switching languages immediately re-translates any visible banner.
4. **RTL Safety (`ar`)**: Use CSS logical properties (`start`/`end`, `ps-`/`pe-`, `text-start`). Keep technical SVG diagrams inside `dir="ltr"` wrappers with `unicode-bidi="plaintext"` on `<text>` nodes so Arabic text never clips or collides.
5. **Formatting**: Use `Intl.NumberFormat` and `Intl.DateTimeFormat` helpers from `useI18n()`.

## 6. Productivity, Navigation & Performance Patterns

- **Global Command Palette (`⌘K` / `Ctrl+K`)**: Implemented via `GlobalSearchTrigger.vue` + `GlobalSearchDialog.vue` (`el-dialog`) for instant jump across views, recent events, drill execution, and theme toggling.
- **Collapsible Desktop Sidebar & Mobile Drawer**: `SidebarNav.vue` toggles `228px ↔ 64px` (`localStorage["matesec.sidebar_collapsed"]`) on desktop, while viewports `< 1024px` use a hamburger button opening an `el-drawer`.
- **Persisted Incident Status Store**: `composables/useIncidentStore.ts` syncs investigation status (`open` / `investigating` / `contained` / `resolved`) across `EventsTableCard`, `EventInspectorPanel`, and `IncidentHeroHeader` via `localStorage`.
- **Batch Event Operations**: `BatchActionBar.vue` supports multi-session ban and JSON export directly above the events table.
- **Vite 8 Code Splitting**: `vite.config.ts` splits `vendor-echarts`, `vendor-element-plus`, and `vendor-vue`, while non-default views lazy-load via `defineAsyncComponent`.

## 7. Verification Checklist

Before committing any `web/` change:
1. Run `cd web && npx tsc --noEmit && npm run build`.
2. Sync `web/dist/*` into `apps/matesec-hub/internal/webui/static/` (cleaning stale hashed files first) and rebuild `matesec-hub`.
3. Verify visually in browser at `1280x800` (Dark + Light + `ar` RTL) and `390x844` mobile (zero horizontal overflow, zero console/network errors).
4. Run `bash .harness/check.sh --all` and ensure EXIT `0`.
5. Commit with `rex <rex@easeos.com>` without bypassing `.harness` hooks.
