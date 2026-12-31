<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import GatewayTopology from './components/GatewayTopology.vue'
import SidebarNav, { type ConsoleView } from './components/SidebarNav.vue'
import {
  createTransportAdapter,
  type AgentNodeItem,
  type BundleHistoryItem,
  type NodeStatus,
  type SecurityEvent,
  type ThreatIntelSummary,
} from './transport/adapter'
import { useTheme, type ThemePreference } from './composables/useTheme'
import { useI18n, type LocaleCode, type Messages } from './i18n'

const adapter = createTransportAdapter()
const { theme, resolvedTheme, setTheme } = useTheme()
const { locale, setLocale, localeOptions, t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()

const activeView = ref<ConsoleView>('overview')
const status = ref<NodeStatus>({
  mode: 'loading',
  bundleId: 'default',
  bundleVersion: '-',
  bundleEtag: '-',
  verifyingKeyHex: '',
  panicEnabled: false,
  requestsTotal: 0,
  allowedTotal: 0,
  blockedTotal: 0,
  tarpittedTotal: 0,
  honeyLootHits: 0,
  dlpRedactionsTotal: 0,
  mcpPoisoningBlocked: 0,
  agentCount: 0,
  avgDecisionUs: 0,
  maxDecisionUs: 0,
  policyReloads: 0,
  transport: adapter.kind,
})
const agents = ref<AgentNodeItem[]>([])
const events = ref<SecurityEvent[]>([])
const intel = ref<ThreatIntelSummary>({
  totalEventsAnalyzed: 0,
  honeyLootHits: 0,
  byMitreTechnique: {},
  byOwaspLlm: {},
  byAction: {},
})
const bundleHistory = ref<BundleHistoryItem[]>([])

const bundlePath = ref('bundles/default')
const isolateId = ref('')
const actionFilter = ref<'all' | 'tarpit' | 'block' | 'allow'>('all')
const searchQuery = ref('')
const selectedEvent = ref<SecurityEvent | null>(null)
const simulating = ref(false)
const feedback = ref<{ tone: 'ok' | 'warn' | 'error'; key: keyof Messages; params?: Record<string, string | number> } | null>(null)
const feedbackText = computed(() => (feedback.value ? t(feedback.value.key, feedback.value.params) : ''))

const decisionChartEl = ref<HTMLDivElement | null>(null)
const stageChartEl = ref<HTMLDivElement | null>(null)
let decisionChart: echarts.ECharts | null = null
let stageChart: echarts.ECharts | null = null
let timer: number | undefined

const viewTitle = computed(() => {
  switch (activeView.value) {
    case 'forensics':
      return t('viewForensicsTitle')
    case 'policy':
      return t('viewPolicyTitle')
    default:
      return t('viewOverviewTitle')
  }
})

const transportLabel = computed(() =>
  status.value.transport === 'tauri-ipc' ? t('transportTauri') : t('transportHttp'),
)

const modeLabel = computed(() => {
  switch (status.value.mode) {
    case 'active':
      return t('modeActive')
    case 'monitor':
      return t('modeMonitor')
    case 'panic_block_all':
    case 'block_all':
      return t('modePanicBlockAll')
    case 'panic_passthrough':
    case 'passthrough':
      return t('modePanicPassthrough')
    case 'hub-control':
      return t('modeHubControl')
    case 'loading':
      return t('modeLoading')
    default:
      return status.value.mode
  }
})

const themeOptions = computed<{ value: ThemePreference; label: string }[]>(() => [
  { value: 'light', label: t('themeLight') },
  { value: 'dark', label: t('themeDark') },
  { value: 'system', label: t('themeSystem') },
])

const filteredEvents = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return events.value.filter((ev) => {
    if (actionFilter.value !== 'all' && ev.action !== actionFilter.value) return false
    if (!q) return true
    return (
      ev.path.toLowerCase().includes(q) ||
      (ev.mcpTool ?? '').toLowerCase().includes(q) ||
      ev.sessionId.toLowerCase().includes(q) ||
      (ev.mitreTechnique ?? '').toLowerCase().includes(q) ||
      (ev.owaspLlm ?? '').toLowerCase().includes(q) ||
      ev.matchedRules.some((r) => r.toLowerCase().includes(q))
    )
  })
})

const intelRows = computed(() => {
  const rows: { framework: string; key: string; name: string; count: number; isMitre: boolean }[] = []
  for (const [name, count] of Object.entries(intel.value.byMitreTechnique)) {
    rows.push({ framework: t('intelMitre'), key: `mitre:${name}`, name, count: Number(count), isMitre: true })
  }
  for (const [name, count] of Object.entries(intel.value.byOwaspLlm)) {
    rows.push({ framework: t('intelOwasp'), key: `owasp:${name}`, name, count: Number(count), isMitre: false })
  }
  return rows.sort((a, b) => b.count - a.count)
})

const stageCounts = computed(() => {
  const counts = new Map<string, number>()
  for (const ev of events.value) {
    const label = localizeStage(ev.stage)
    counts.set(label, (counts.get(label) ?? 0) + 1)
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
})

const totalDecisions = computed(
  () =>
    status.value.allowedTotal +
    status.value.tarpittedTotal +
    status.value.blockedTotal +
    status.value.honeyLootHits,
)

function cssVar(name: string): string {
  if (typeof window === 'undefined') return ''
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
}

function actionStyle(action: string): Record<string, string> {
  if (action === 'allow') {
    return {
      color: 'var(--status-allow)',
      backgroundColor: 'var(--status-allow-bg)',
      borderColor: 'color-mix(in srgb, var(--status-allow) 30%, transparent)',
    }
  }
  if (action === 'block') {
    return {
      color: 'var(--status-block)',
      backgroundColor: 'var(--status-block-bg)',
      borderColor: 'color-mix(in srgb, var(--status-block) 30%, transparent)',
    }
  }
  if (action === 'honey_loot' || action === 'honeyloot') {
    return {
      color: 'var(--status-honey)',
      backgroundColor: 'var(--status-honey-bg)',
      borderColor: 'color-mix(in srgb, var(--status-honey) 30%, transparent)',
    }
  }
  return {
    color: 'var(--status-tarpit)',
    backgroundColor: 'var(--status-tarpit-bg)',
    borderColor: 'color-mix(in srgb, var(--status-tarpit) 30%, transparent)',
  }
}

function isAgentOnline(lastHeartbeatMs: number): boolean {
  if (!lastHeartbeatMs) return false
  return Date.now() - lastHeartbeatMs < 60_000
}

function onLocaleChange(event: Event) {
  const target = event.target as HTMLSelectElement
  setLocale(target.value as LocaleCode)
}

function renderCharts() {
  if (activeView.value !== 'overview') return
  const textPrimary = cssVar('--text-primary')
  const textMuted = cssVar('--text-muted')
  const bgSurface = cssVar('--bg-surface')
  const borderHairline = cssVar('--border-hairline')
  const cAllow = cssVar('--status-allow')
  const cTarpit = cssVar('--status-tarpit')
  const cBlock = cssVar('--status-block')
  const cHoney = cssVar('--status-honey')
  const cAccent = cssVar('--accent')
  const cEmpty = resolvedTheme.value === 'dark' ? '#1f2b3b' : '#e2e8f0'

  if (decisionChartEl.value) {
    if (!decisionChart) decisionChart = echarts.init(decisionChartEl.value)
    const total = totalDecisions.value
    if (total === 0) {
      decisionChart.setOption(
        {
          backgroundColor: 'transparent',
          tooltip: { show: false },
          legend: {
            bottom: 0,
            textStyle: { color: textMuted, fontSize: 11 },
            itemWidth: 10,
            itemHeight: 10,
            data: [t('actionAllow'), t('actionTarpit'), t('actionBlock'), t('actionHoneyLoot')],
          },
          graphic: {
            type: 'text',
            left: 'center',
            top: '37%',
            style: {
              text: `${formatNumber(0)}\n${t('chartEmpty')}`,
              textAlign: 'center',
              fill: textMuted,
              fontSize: 12,
              fontWeight: 500,
              lineHeight: 18,
            },
          },
          series: [
            {
              name: t('chartSeriesName'),
              type: 'pie',
              radius: ['54%', '74%'],
              center: ['50%', '43%'],
              silent: true,
              label: { show: false },
              animation: false,
              itemStyle: { color: cEmpty },
              data: [{ value: 1, name: t('chartEmpty') }],
            },
          ],
        },
        true,
      )
    } else {
      decisionChart.setOption(
        {
          backgroundColor: 'transparent',
          animationDurationUpdate: 220,
          tooltip: {
            show: true,
            trigger: 'item',
            backgroundColor: bgSurface,
            borderColor: borderHairline,
            textStyle: { color: textPrimary, fontSize: 12 },
          },
          legend: {
            bottom: 0,
            textStyle: { color: textMuted, fontSize: 11 },
            itemWidth: 10,
            itemHeight: 10,
          },
          graphic: {
            type: 'text',
            left: 'center',
            top: '39%',
            style: {
              text: formatNumber(total),
              textAlign: 'center',
              fill: textPrimary,
              fontSize: 21,
              fontWeight: 700,
            },
          },
          series: [
            {
              name: t('chartSeriesName'),
              type: 'pie',
              radius: ['54%', '74%'],
              center: ['50%', '43%'],
              itemStyle: {
                borderRadius: 4,
                borderColor: bgSurface,
                borderWidth: 2,
              },
              label: { show: false },
              data: [
                { value: status.value.allowedTotal, name: t('actionAllow'), itemStyle: { color: cAllow } },
                { value: status.value.tarpittedTotal, name: t('actionTarpit'), itemStyle: { color: cTarpit } },
                { value: status.value.blockedTotal, name: t('actionBlock'), itemStyle: { color: cBlock } },
                { value: status.value.honeyLootHits, name: t('actionHoneyLoot'), itemStyle: { color: cHoney } },
              ].filter((d) => d.value > 0),
            },
          ],
        },
        true,
      )
    }
    decisionChart.resize()
  }

  if (stageChartEl.value) {
    if (!stageChart) stageChart = echarts.init(stageChartEl.value)
    const rows = stageCounts.value
    if (rows.length === 0) {
      stageChart.setOption(
        {
          backgroundColor: 'transparent',
          xAxis: { show: false },
          yAxis: { show: false },
          series: [],
          graphic: {
            type: 'text',
            left: 'center',
            top: 'middle',
            style: {
              text: t('chartEmpty'),
              fill: textMuted,
              fontSize: 12,
              fontWeight: 500,
            },
          },
        },
        true,
      )
    } else {
      const reversed = [...rows].reverse()
      stageChart.setOption(
        {
          backgroundColor: 'transparent',
          animationDurationUpdate: 220,
          grid: { top: 10, bottom: 26, left: 8, right: 24, containLabel: true },
          tooltip: {
            trigger: 'axis',
            axisPointer: { type: 'shadow' },
            backgroundColor: bgSurface,
            borderColor: borderHairline,
            textStyle: { color: textPrimary, fontSize: 12 },
          },
          xAxis: {
            type: 'value',
            minInterval: 1,
            axisLabel: { color: textMuted, fontSize: 11 },
            splitLine: { lineStyle: { color: borderHairline } },
          },
          yAxis: {
            type: 'category',
            data: reversed.map((r) => r[0]),
            axisLine: { lineStyle: { color: borderHairline } },
            axisTick: { show: false },
            axisLabel: { color: textPrimary, fontSize: 11.5 },
          },
          series: [
            {
              name: t('chartStageSeriesName'),
              type: 'bar',
              barMaxWidth: 18,
              itemStyle: { color: cAccent, borderRadius: [0, 4, 4, 0] },
              data: reversed.map((r) => r[1]),
            },
          ],
        },
        true,
      )
    }
    stageChart.resize()
  }
}

function disposeCharts() {
  decisionChart?.dispose()
  decisionChart = null
  stageChart?.dispose()
  stageChart = null
}

function handleResize() {
  decisionChart?.resize()
  stageChart?.resize()
}

async function refresh() {
  try {
    const [s, e, ti, bh, ag] = await Promise.all([
      adapter.getStatus(),
      adapter.listEvents(80),
      adapter.getThreatIntel().catch(() => intel.value),
      adapter.listBundleHistory(10).catch(() => bundleHistory.value),
      adapter.listAgents().catch(() => agents.value),
    ])
    status.value = s
    events.value = e
    intel.value = ti
    bundleHistory.value = bh
    agents.value = ag
    await nextTick()
    if (feedback.value?.key === 'feedbackSyncPaused') {
      feedback.value = null
    }
    renderCharts()
  } catch {
    feedback.value = { tone: 'warn', key: 'feedbackSyncPaused' }
  }
}

async function triggerSimulate() {
  simulating.value = true
  try {
    const res = await adapter.simulateAttack()
    feedback.value = res.ok
      ? { tone: 'ok', key: 'feedbackSimulated' }
      : { tone: 'error', key: 'feedbackFailed', params: { message: res.message || t('notAvailable') } }
    await refresh()
  } finally {
    simulating.value = false
  }
}

async function triggerBroadcastReload() {
  const res = await adapter.broadcastReload()
  feedback.value = res.ok
    ? { tone: 'ok', key: 'feedbackBroadcast', params: { etag: res.etag || status.value.bundleEtag } }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  await refresh()
}

async function isolateTarget(sidOverride?: string) {
  const sid = (sidOverride ?? isolateId.value).trim()
  if (!sid) return
  const res = await adapter.isolateSession(sid)
  feedback.value = res.ok
    ? { tone: 'ok', key: 'feedbackIsolated', params: { session: sid } }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  if (!sidOverride) isolateId.value = ''
  await refresh()
}

async function reloadBundle() {
  const res = await adapter.loadPolicy(bundlePath.value)
  feedback.value = res.ok
    ? { tone: 'ok', key: 'feedbackReloaded', params: { message: res.message || status.value.bundleVersion } }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  await refresh()
}

async function togglePanic() {
  const next = !status.value.panicEnabled
  const res = await adapter.setPanic(next, 'block_all')
  if (res.ok) {
    feedback.value = { tone: next ? 'warn' : 'ok', key: next ? 'feedbackPanicOn' : 'feedbackPanicOff' }
  } else {
    feedback.value = { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  }
  await refresh()
}

function toggleEventDetail(ev: SecurityEvent) {
  selectedEvent.value = selectedEvent.value?.id === ev.id ? null : ev
}

watch(activeView, async (view, prev) => {
  if (prev === 'overview' && view !== 'overview') {
    disposeCharts()
  }
  if (view === 'overview') {
    await nextTick()
    renderCharts()
  }
})

watch([resolvedTheme, locale], () => {
  nextTick(() => renderCharts())
})

onMounted(() => {
  refresh()
  window.addEventListener('resize', handleResize)
  timer = window.setInterval(refresh, 3000)
})

onUnmounted(() => {
  window.removeEventListener('resize', handleResize)
  if (timer) window.clearInterval(timer)
  disposeCharts()
})
</script>

<template>
  <div class="min-h-screen flex flex-col lg:flex-row" style="background-color: var(--bg-canvas); color: var(--text-primary)">
    <!-- Left Navigation Rail -->
    <SidebarNav
      :active-view="activeView"
      :status="status"
      :mode-label="modeLabel"
      :transport-label="transportLabel"
      @select="activeView = $event"
    />

    <!-- Main Workspace Column -->
    <div class="flex-1 min-w-0 flex flex-col">
      <!-- Single-Line Top Bar -->
      <header
        class="px-5 md:px-7 py-3.5 hairline-b flex flex-wrap items-center justify-between gap-3"
        style="background-color: var(--bg-surface)"
      >
        <h1 class="text-base md:text-lg font-semibold tracking-tight truncate" style="color: var(--text-primary)">
          {{ viewTitle }}
        </h1>

        <div class="flex flex-wrap items-center gap-2">
          <!-- Primary Action: Simulate Attack -->
          <button
            type="button"
            @click="triggerSimulate"
            :disabled="simulating"
            class="gateway-btn-primary px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap"
          >
            {{ simulating ? t('simulating') : t('simulateAttack') }}
          </button>

          <!-- Language Selector (12 Locales) -->
          <label class="sr-only" for="matesec-lang-select">{{ t('languageLabel') }}</label>
          <div class="relative flex items-center">
            <svg
              class="w-3.5 h-3.5 absolute start-2.5 pointer-events-none"
              style="color: var(--text-muted)"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <circle cx="12" cy="12" r="10" />
              <path d="M2 12h20" />
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
            </svg>
            <select
              id="matesec-lang-select"
              :value="locale"
              @change="onLocaleChange"
              class="gateway-input ps-8 pe-3 py-1.5 rounded-md text-xs font-medium"
            >
              <option v-for="opt in localeOptions" :key="opt.code" :value="opt.code">
                {{ opt.nativeName }}
              </option>
            </select>
          </div>

          <!-- Theme Segmented Control -->
          <div
            class="inline-flex items-center rounded-md p-0.5 surface-subtle"
            role="group"
            :aria-label="t('themeGroupLabel')"
          >
            <button
              v-for="opt in themeOptions"
              :key="opt.value"
              type="button"
              @click="setTheme(opt.value)"
              :title="opt.label"
              :aria-pressed="theme === opt.value"
              class="gateway-link inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-medium whitespace-nowrap"
              :style="
                theme === opt.value
                  ? {
                      backgroundColor: 'var(--bg-surface)',
                      color: 'var(--text-primary)',
                    }
                  : {
                      color: 'var(--text-muted)',
                    }
              "
            >
              <svg v-if="opt.value === 'light'" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="4" />
                <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
              </svg>
              <svg v-else-if="opt.value === 'dark'" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
              </svg>
              <svg v-else class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="2" y="3" width="20" height="14" rx="2" />
                <path d="M8 21h8M12 17v4" />
              </svg>
              <span class="hidden sm:inline">{{ opt.label }}</span>
            </button>
          </div>
        </div>
      </header>

      <!-- Main Content Container -->
      <main class="flex-1 p-5 md:p-7 space-y-6 max-w-[1440px] w-full mx-auto">
        <!-- Feedback Banner -->
        <div
          v-if="feedback"
          class="flex items-center justify-between gap-3 px-4 py-2.5 rounded-md text-xs border"
          :style="
            feedback.tone === 'error'
              ? {
                  backgroundColor: 'var(--status-block-bg)',
                  borderColor: 'color-mix(in srgb, var(--status-block) 32%, transparent)',
                  color: 'var(--status-block)',
                }
              : feedback.tone === 'warn'
                ? {
                    backgroundColor: 'var(--status-tarpit-bg)',
                    borderColor: 'color-mix(in srgb, var(--status-tarpit) 32%, transparent)',
                    color: 'var(--status-tarpit)',
                  }
                : {
                    backgroundColor: 'var(--accent-soft)',
                    borderColor: 'color-mix(in srgb, var(--accent) 32%, transparent)',
                    color: 'var(--accent-text)',
                  }
          "
        >
          <span>{{ feedbackText }}</span>
          <button
            type="button"
            @click="feedback = null"
            class="font-semibold px-1 opacity-80 hover:opacity-100"
            :aria-label="t('dismiss')"
          >
            ×
          </button>
        </div>

        <!-- VIEW 1: OVERVIEW -->
        <template v-if="activeView === 'overview'">
          <!-- Live Gateway Topology -->
          <GatewayTopology :status="status" />

          <!-- 5-Cell Hairline KPI Grid -->
          <section class="surface-panel rounded-lg overflow-hidden grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5">
            <div class="px-5 py-4 hairline-b sm:border-b-0 hairline-e">
              <div class="text-xs font-medium" style="color: var(--text-muted)">{{ t('kpiRequests') }}</div>
              <div class="text-2xl font-semibold mt-1.5 tabular-nums" style="color: var(--text-primary)">
                {{ formatNumber(status.requestsTotal) }}
              </div>
              <div class="text-[11px] mt-1 tabular-nums" style="color: var(--text-muted)">
                {{ t('kpiAllowedSub', { count: formatNumber(status.allowedTotal) }) }}
              </div>
            </div>

            <div class="px-5 py-4 hairline-b sm:border-b-0 lg:hairline-e">
              <div class="text-xs font-medium" style="color: var(--text-muted)">{{ t('kpiTarpitted') }}</div>
              <div class="text-2xl font-semibold mt-1.5 tabular-nums" style="color: var(--status-tarpit)">
                {{ formatNumber(status.tarpittedTotal) }}
              </div>
              <div class="text-[11px] mt-1" style="color: var(--text-muted)">
                {{ t('kpiIsolatedSub') }}
              </div>
            </div>

            <div class="px-5 py-4 hairline-b lg:border-b-0 hairline-e">
              <div class="text-xs font-medium" style="color: var(--text-muted)">{{ t('kpiBlocked') }}</div>
              <div class="text-2xl font-semibold mt-1.5 tabular-nums" style="color: var(--status-block)">
                {{ formatNumber(status.blockedTotal) }}
              </div>
              <div class="text-[11px] mt-1 tabular-nums" style="color: var(--text-muted)">
                {{ t('kpiMcpSub', { count: formatNumber(status.mcpPoisoningBlocked) }) }}
              </div>
            </div>

            <div class="px-5 py-4 hairline-b lg:border-b-0 lg:hairline-e">
              <div class="text-xs font-medium" style="color: var(--text-muted)">{{ t('kpiHoneyLoot') }}</div>
              <div class="text-2xl font-semibold mt-1.5 tabular-nums" style="color: var(--status-honey)">
                {{ formatNumber(status.honeyLootHits) }}
              </div>
              <div class="text-[11px] mt-1 tabular-nums" style="color: var(--text-muted)">
                {{ t('kpiDlpSub', { count: formatNumber(status.dlpRedactionsTotal) }) }}
              </div>
            </div>

            <div class="px-5 py-4 col-span-2 sm:col-span-1">
              <div class="text-xs font-medium" style="color: var(--text-muted)">{{ t('kpiLatency') }}</div>
              <div class="text-2xl font-semibold mt-1.5 tabular-nums" style="color: var(--accent-text)">
                {{ formatNumber(status.avgDecisionUs) }}µs
              </div>
              <div class="text-[11px] mt-1 tabular-nums" style="color: var(--text-muted)">
                {{ t('kpiMaxLatency', { value: formatNumber(status.maxDecisionUs) }) }}
              </div>
            </div>
          </section>

          <!-- Charts Row -->
          <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div class="surface-panel rounded-lg overflow-hidden">
              <div class="px-5 py-3.5 hairline-b">
                <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('chartDecisionTitle') }}
                </h2>
              </div>
              <div class="p-4">
                <div ref="decisionChartEl" class="h-64 w-full"></div>
              </div>
            </div>

            <div class="surface-panel rounded-lg overflow-hidden">
              <div class="px-5 py-3.5 hairline-b">
                <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('chartStageTitle') }}
                </h2>
              </div>
              <div class="p-4">
                <div ref="stageChartEl" class="h-64 w-full"></div>
              </div>
            </div>
          </section>

          <!-- Threat Intelligence Table -->
          <section class="surface-panel rounded-lg overflow-hidden">
            <div class="px-5 py-3.5 hairline-b flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('threatIntelTitle') }}
                </h2>
                <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                  {{ t('threatIntelSubtitle') }}
                </p>
              </div>
              <a
                href="/api/v1/report/markdown"
                target="_blank"
                rel="noopener"
                class="gateway-btn-ghost px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap"
              >
                {{ t('exportReport') }}
              </a>
            </div>
            <div class="overflow-x-auto">
              <table class="w-full text-start text-xs">
                <thead class="hairline-b" style="background-color: var(--bg-subtle); color: var(--text-muted)">
                  <tr>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colFramework') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colTechnique') }}</th>
                    <th class="px-5 py-2.5 text-end font-medium">{{ t('colHits') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="row in intelRows"
                    :key="row.key"
                    class="hairline-b last:border-b-0"
                  >
                    <td class="px-5 py-2.5 whitespace-nowrap" :style="{ color: row.isMitre ? 'var(--status-dlp)' : 'var(--status-honey)' }">
                      {{ row.framework }}
                    </td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--text-primary)">
                      {{ row.name }}
                    </td>
                    <td class="px-5 py-2.5 text-end font-semibold tabular-nums" style="color: var(--text-primary)">
                      {{ formatNumber(row.count) }}
                    </td>
                  </tr>
                  <tr v-if="!intelRows.length">
                    <td colspan="3" class="px-5 py-8 text-center" style="color: var(--text-muted)">
                      {{ t('threatIntelEmpty') }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </template>

        <!-- VIEW 2: TRAFFIC & FORENSICS -->
        <template v-else-if="activeView === 'forensics'">
          <section class="surface-panel rounded-lg overflow-hidden">
            <div class="px-5 py-3.5 hairline-b flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('eventsTitle') }}
                </h2>
                <p class="text-xs mt-0.5 tabular-nums" style="color: var(--text-muted)">
                  {{ t('eventsCountSummary', { shown: formatNumber(filteredEvents.length), total: formatNumber(events.length) }) }}
                </p>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <div class="inline-flex rounded-md p-0.5 surface-subtle">
                  <button
                    v-for="f in (['all', 'tarpit', 'block', 'allow'] as const)"
                    :key="f"
                    type="button"
                    @click="actionFilter = f"
                    class="gateway-link px-2.5 py-1 rounded text-xs font-medium whitespace-nowrap"
                    :style="
                      actionFilter === f
                        ? { backgroundColor: 'var(--bg-surface)', color: 'var(--text-primary)' }
                        : { color: 'var(--text-muted)' }
                    "
                  >
                    {{ f === 'all' ? t('filterAll') : localizeAction(f) }}
                  </button>
                </div>
                <input
                  v-model="searchQuery"
                  type="search"
                  class="gateway-input rounded-md px-3 py-1.5 text-xs w-60 max-w-full"
                  :placeholder="t('searchEventsPlaceholder')"
                />
              </div>
            </div>

            <div class="overflow-x-auto">
              <table class="w-full text-start text-xs">
                <thead class="hairline-b" style="background-color: var(--bg-subtle); color: var(--text-muted)">
                  <tr>
                    <th class="px-2.5 py-2.5 text-start font-medium whitespace-nowrap">{{ t('colTime') }}</th>
                    <th class="px-2.5 py-2.5 text-start font-medium whitespace-nowrap">{{ t('colAction') }}</th>
                    <th class="px-2.5 py-2.5 text-start font-medium whitespace-nowrap">{{ t('colStage') }}</th>
                    <th class="px-2.5 py-2.5 text-start font-medium">{{ t('colPathMcp') }}</th>
                    <th class="px-2.5 py-2.5 text-start font-medium whitespace-nowrap">{{ t('colSession') }}</th>
                    <th class="px-2.5 py-2.5 text-end font-medium whitespace-nowrap">{{ t('colLatency') }}</th>
                    <th class="px-2.5 py-2.5 text-start font-medium whitespace-nowrap">{{ t('colMitre') }}</th>
                    <th class="px-2.5 py-2.5 text-start font-medium">{{ t('colRules') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="ev in filteredEvents"
                    :key="ev.id"
                    @click="toggleEventDetail(ev)"
                    class="gateway-link hairline-b last:border-b-0 cursor-pointer"
                    :style="selectedEvent?.id === ev.id ? { backgroundColor: 'var(--accent-soft)' } : undefined"
                  >
                    <td class="px-2.5 py-2.5 whitespace-nowrap tabular-nums font-mono-tech" style="color: var(--text-muted)">
                      {{ formatTime(ev.timeMs) }}
                    </td>
                    <td class="px-2.5 py-2.5 whitespace-nowrap">
                      <span
                        class="inline-block px-2 py-0.5 rounded border text-[11px] font-medium"
                        :style="actionStyle(ev.action)"
                      >
                        {{ localizeAction(ev.action) }}
                      </span>
                    </td>
                    <td class="px-2.5 py-2.5 max-w-[125px] truncate" :title="localizeStage(ev.stage)" style="color: var(--text-secondary)">
                      {{ localizeStage(ev.stage) }}
                    </td>
                    <td class="px-2.5 py-2.5 max-w-[140px] truncate font-mono-tech" :title="ev.mcpTool ? `${ev.path} [${ev.mcpTool}]` : ev.path" style="color: var(--text-primary)">
                      {{ ev.path }}
                      <span v-if="ev.mcpTool" style="color: var(--accent-text)"> [{{ ev.mcpTool }}]</span>
                    </td>
                    <td class="px-2.5 py-2.5 max-w-[96px] truncate font-mono-tech" :title="ev.sessionId" style="color: var(--text-muted)">
                      {{ ev.sessionId }}
                    </td>
                    <td class="px-2.5 py-2.5 text-end whitespace-nowrap tabular-nums font-mono-tech" style="color: var(--status-allow)">
                      {{ formatNumber(ev.latencyUs) }}µs
                    </td>
                    <td class="px-2.5 py-2.5 max-w-[115px] truncate font-mono-tech" :title="ev.mitreTechnique || ev.owaspLlm || ''" style="color: var(--status-dlp)">
                      {{ ev.mitreTechnique || ev.owaspLlm || t('notAvailable') }}
                    </td>
                    <td class="px-2.5 py-2.5 max-w-[125px] truncate font-mono-tech" :title="ev.matchedRules.join(', ')" style="color: var(--status-honey)">
                      {{ ev.matchedRules.join(', ') || t('notAvailable') }}
                    </td>
                  </tr>
                  <tr v-if="!filteredEvents.length">
                    <td colspan="8" class="px-5 py-12 text-center" style="color: var(--text-muted)">
                      {{ t('eventsEmpty') }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- Event Detail Panel -->
            <div v-if="selectedEvent" class="px-5 py-4 hairline-t space-y-3" style="background-color: var(--bg-subtle)">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <div class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('eventDetailTitle') }}
                </div>
                <div class="flex items-center gap-2">
                  <button
                    type="button"
                    @click="isolateTarget(selectedEvent.sessionId)"
                    class="gateway-btn-primary px-3 py-1.5 rounded-md text-xs font-medium"
                  >
                    {{ t('isolateThisSession') }}
                  </button>
                  <button
                    type="button"
                    @click="selectedEvent = null"
                    class="gateway-btn-ghost px-3 py-1.5 rounded-md text-xs font-medium"
                  >
                    {{ t('eventDetailClose') }}
                  </button>
                </div>
              </div>

              <dl class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5 text-xs">
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailId') }}</dt>
                  <dd class="font-mono-tech mt-0.5 break-all" style="color: var(--text-primary)">{{ selectedEvent.id }}</dd>
                </div>
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailTime') }}</dt>
                  <dd class="tabular-nums mt-0.5" style="color: var(--text-primary)">{{ formatTime(selectedEvent.timeMs, true) }}</dd>
                </div>
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailSession') }}</dt>
                  <dd class="font-mono-tech mt-0.5" style="color: var(--text-primary)">{{ selectedEvent.sessionId }}</dd>
                </div>
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailMethodPath') }}</dt>
                  <dd class="font-mono-tech mt-0.5 break-all" style="color: var(--text-primary)">{{ selectedEvent.method }} {{ selectedEvent.path }}</dd>
                </div>
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailMcpTool') }}</dt>
                  <dd class="font-mono-tech mt-0.5" style="color: var(--text-primary)">{{ selectedEvent.mcpTool || t('notAvailable') }}</dd>
                </div>
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailMitre') }}</dt>
                  <dd class="font-mono-tech mt-0.5" style="color: var(--status-dlp)">
                    {{ selectedEvent.mitreTactic || t('notAvailable') }} / {{ selectedEvent.mitreTechnique || t('notAvailable') }}
                  </dd>
                </div>
                <div>
                  <dt style="color: var(--text-muted)">{{ t('detailOwasp') }}</dt>
                  <dd class="font-mono-tech mt-0.5" style="color: var(--status-honey)">{{ selectedEvent.owaspLlm || t('notAvailable') }}</dd>
                </div>
                <div class="md:col-span-2">
                  <dt style="color: var(--text-muted)">{{ t('detailRules') }}</dt>
                  <dd class="font-mono-tech mt-0.5" style="color: var(--text-primary)">{{ selectedEvent.matchedRules.join(', ') || t('notAvailable') }}</dd>
                </div>
                <div v-if="selectedEvent.reason" class="md:col-span-2 lg:col-span-3">
                  <dt style="color: var(--text-muted)">{{ t('detailReason') }}</dt>
                  <dd class="mt-0.5" style="color: var(--text-secondary)">{{ selectedEvent.reason }}</dd>
                </div>
              </dl>
            </div>
          </section>
        </template>

        <!-- VIEW 3: POLICY & FLEET -->
        <template v-else>
          <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <!-- Signed Policy Hot-Reload -->
            <div class="surface-panel rounded-lg overflow-hidden">
              <div class="px-5 py-3.5 hairline-b">
                <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('policyBundleTitle') }}
                </h2>
                <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                  {{ t('policyBundleSubtitle') }}
                </p>
              </div>
              <div class="p-5 space-y-4">
                <div class="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <div style="color: var(--text-muted)">{{ t('activeVersionLabel') }}</div>
                    <div class="font-mono-tech font-semibold mt-0.5" style="color: var(--text-primary)">
                      {{ status.bundleId }} v{{ status.bundleVersion }}
                    </div>
                  </div>
                  <div>
                    <div style="color: var(--text-muted)">{{ t('policyReloadsLabel') }}</div>
                    <div class="font-mono-tech font-semibold mt-0.5 tabular-nums" style="color: var(--text-primary)">
                      {{ formatNumber(status.policyReloads) }}
                    </div>
                  </div>
                  <div class="col-span-2">
                    <div style="color: var(--text-muted)">{{ t('activeEtagLabel') }}</div>
                    <div class="font-mono-tech mt-0.5 break-all" style="color: var(--accent-text)">
                      {{ status.bundleEtag || t('notAvailable') }}
                    </div>
                  </div>
                  <div class="col-span-2">
                    <div style="color: var(--text-muted)">{{ t('verifyingKeyLabel') }}</div>
                    <div class="font-mono-tech mt-0.5 break-all text-[11px]" style="color: var(--text-secondary)">
                      {{ status.verifyingKeyHex || t('notAvailable') }}
                    </div>
                  </div>
                </div>

                <div class="flex flex-wrap items-center gap-2 pt-3 hairline-t">
                  <input
                    v-model="bundlePath"
                    type="text"
                    class="gateway-input rounded-md px-3 py-1.5 text-xs font-mono-tech flex-1 min-w-[180px]"
                    :placeholder="t('bundlePlaceholder')"
                  />
                  <button
                    type="button"
                    @click="reloadBundle"
                    class="gateway-btn-primary px-3.5 py-1.5 rounded-md text-xs font-medium whitespace-nowrap"
                  >
                    {{ t('hotReload') }}
                  </button>
                  <button
                    type="button"
                    @click="triggerBroadcastReload"
                    class="gateway-btn-ghost px-3.5 py-1.5 rounded-md text-xs font-medium whitespace-nowrap"
                  >
                    {{ t('broadcastReload') }}
                  </button>
                </div>
              </div>
            </div>

            <!-- Session Micro-Isolation & Panic Breaker -->
            <div class="surface-panel rounded-lg overflow-hidden">
              <div class="px-5 py-3.5 hairline-b">
                <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                  {{ t('containmentTitle') }}
                </h2>
                <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                  {{ t('containmentSubtitle') }}
                </p>
              </div>
              <div class="p-5 space-y-5">
                <div class="flex flex-wrap items-center gap-2">
                  <input
                    v-model="isolateId"
                    type="text"
                    @keyup.enter="isolateTarget()"
                    class="gateway-input rounded-md px-3 py-1.5 text-xs font-mono-tech flex-1 min-w-[180px]"
                    :placeholder="t('isolatePlaceholder')"
                  />
                  <button
                    type="button"
                    @click="isolateTarget()"
                    class="gateway-btn-ghost px-3.5 py-1.5 rounded-md text-xs font-medium whitespace-nowrap"
                    :style="{ color: 'var(--status-tarpit)', borderColor: 'color-mix(in srgb, var(--status-tarpit) 40%, transparent)' }"
                  >
                    {{ t('isolateButton') }}
                  </button>
                </div>

                <div class="pt-4 hairline-t space-y-3">
                  <div class="flex items-start justify-between gap-4">
                    <div>
                      <div class="text-xs font-semibold" style="color: var(--text-primary)">
                        {{ t('panicLabel') }}
                      </div>
                      <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                        {{ t('panicDescription') }}
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    @click="togglePanic"
                    class="px-4 py-2 rounded-md text-xs font-medium whitespace-nowrap border gateway-link"
                    :style="
                      status.panicEnabled
                        ? {
                            backgroundColor: 'var(--status-allow-bg)',
                            borderColor: 'color-mix(in srgb, var(--status-allow) 40%, transparent)',
                            color: 'var(--status-allow)',
                          }
                        : {
                            backgroundColor: 'var(--status-block-bg)',
                            borderColor: 'color-mix(in srgb, var(--status-block) 40%, transparent)',
                            color: 'var(--status-block)',
                          }
                    "
                  >
                    {{ status.panicEnabled ? t('panicDisable') : t('panicEnable') }}
                  </button>
                </div>
              </div>
            </div>
          </section>

          <!-- Signed Bundle History Table -->
          <section class="surface-panel rounded-lg overflow-hidden">
            <div class="px-5 py-3.5 hairline-b">
              <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                {{ t('bundleHistoryTitle') }}
              </h2>
            </div>
            <div class="overflow-x-auto">
              <table class="w-full text-start text-xs">
                <thead class="hairline-b" style="background-color: var(--bg-subtle); color: var(--text-muted)">
                  <tr>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colBundleId') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colVersion') }}</th>
                    <th class="px-5 py-2.5 text-end font-medium">{{ t('colRulesCount') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colEtag') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colDigest') }}</th>
                    <th class="px-5 py-2.5 text-end font-medium">{{ t('colPublishedAt') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="b in bundleHistory"
                    :key="b.etag"
                    class="hairline-b last:border-b-0"
                  >
                    <td class="px-5 py-2.5 font-mono-tech font-medium" style="color: var(--text-primary)">{{ b.bundleId }}</td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--accent-text)">v{{ b.version }}</td>
                    <td class="px-5 py-2.5 text-end tabular-nums" style="color: var(--text-secondary)">
                      {{ t('rulesCount', { count: formatNumber(b.ruleCount) }) }}
                    </td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--text-muted)">{{ b.etag }}</td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--text-muted)">
                      {{ b.sha256 ? b.sha256.slice(0, 16) : t('notAvailable') }}
                    </td>
                    <td class="px-5 py-2.5 text-end tabular-nums" style="color: var(--text-muted)">
                      {{ formatTime(b.createdAtMs, true) }}
                    </td>
                  </tr>
                  <tr v-if="!bundleHistory.length">
                    <td colspan="6" class="px-5 py-8 text-center" style="color: var(--text-muted)">
                      {{ t('bundleHistoryEmpty') }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <!-- Connected Gateway Nodes Fleet Table -->
          <section class="surface-panel rounded-lg overflow-hidden">
            <div class="px-5 py-3.5 hairline-b">
              <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                {{ t('fleetTitle') }}
              </h2>
              <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                {{ t('fleetSubtitle') }}
              </p>
            </div>
            <div class="overflow-x-auto">
              <table class="w-full text-start text-xs">
                <thead class="hairline-b" style="background-color: var(--bg-subtle); color: var(--text-muted)">
                  <tr>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colAgentId') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colHostname') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colPlatform') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colAgentBundle') }}</th>
                    <th class="px-5 py-2.5 text-start font-medium">{{ t('colAgentMode') }}</th>
                    <th class="px-5 py-2.5 text-end font-medium">{{ t('colHeartbeat') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="ag in agents"
                    :key="ag.agentId"
                    class="hairline-b last:border-b-0"
                  >
                    <td class="px-5 py-2.5 font-mono-tech font-medium" style="color: var(--text-primary)">{{ ag.agentId }}</td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--text-secondary)">{{ ag.hostname || t('notAvailable') }}</td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--text-muted)">
                      {{ ag.os || '-' }} / {{ ag.arch || '-' }}
                    </td>
                    <td class="px-5 py-2.5 font-mono-tech" style="color: var(--accent-text)">
                      {{ ag.activeBundleVersion || t('notAvailable') }}
                    </td>
                    <td class="px-5 py-2.5 whitespace-nowrap">
                      <span
                        class="inline-block px-2 py-0.5 rounded border text-[11px] font-medium"
                        :style="
                          isAgentOnline(ag.lastHeartbeatMs)
                            ? {
                                color: 'var(--status-allow)',
                                backgroundColor: 'var(--status-allow-bg)',
                                borderColor: 'color-mix(in srgb, var(--status-allow) 30%, transparent)',
                              }
                            : {
                                color: 'var(--text-muted)',
                                backgroundColor: 'var(--bg-subtle)',
                                borderColor: 'var(--border-hairline)',
                              }
                        "
                      >
                        {{ isAgentOnline(ag.lastHeartbeatMs) ? t('agentOnline') : t('agentStale') }}
                      </span>
                    </td>
                    <td class="px-5 py-2.5 text-end tabular-nums" style="color: var(--text-muted)">
                      {{ formatTime(ag.lastHeartbeatMs, true) }}
                    </td>
                  </tr>
                  <tr v-if="!agents.length">
                    <td colspan="6" class="px-5 py-8 text-center" style="color: var(--text-muted)">
                      {{ t('fleetEmpty') }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </template>
      </main>
    </div>
  </div>
</template>
