<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import {
  createTransportAdapter,
  type BundleHistoryItem,
  type NodeStatus,
  type SecurityEvent,
  type ThreatIntelSummary,
} from './transport/adapter'
import { useTheme, type ThemePreference } from './composables/useTheme'
import { useI18n, type LocaleCode } from './i18n'

const adapter = createTransportAdapter()
const { theme, resolvedTheme, setTheme } = useTheme()
const { locale, setLocale, localeOptions, t } = useI18n()

const status = ref<NodeStatus>({
  mode: 'loading',
  bundleVersion: '-',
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
const events = ref<SecurityEvent[]>([])
const intel = ref<ThreatIntelSummary>({
  totalEventsAnalyzed: 0,
  honeyLootHits: 0,
  byMitreTechnique: {},
  byOwaspLlm: {},
})
const bundleHistory = ref<BundleHistoryItem[]>([])
const bundlePath = ref('bundles/default')
const isolateId = ref('')
const actionFilter = ref<'all' | 'tarpit' | 'block' | 'allow'>('all')
const searchQuery = ref('')
const selectedEvent = ref<SecurityEvent | null>(null)
const simulating = ref(false)
const feedback = ref<{ kind: 'reloaded' | 'failed' | 'sync' | 'raw'; text: string } | null>(null)
const chartEl = ref<HTMLDivElement | null>(null)
let chart: echarts.ECharts | null = null
let timer: number | undefined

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

const feedbackText = computed(() => {
  if (!feedback.value) return ''
  switch (feedback.value.kind) {
    case 'reloaded':
      return t('feedbackReloaded', { message: feedback.value.text })
    case 'failed':
      return t('feedbackFailed', { message: feedback.value.text })
    case 'sync':
      return t('feedbackSyncPaused', { error: feedback.value.text })
    default:
      return feedback.value.text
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

const totalDecisions = computed(
  () =>
    status.value.allowedTotal +
    status.value.tarpittedTotal +
    status.value.blockedTotal +
    status.value.honeyLootHits,
)

function formatAction(action: string): string {
  switch (action) {
    case 'allow':
      return t('actionAllow')
    case 'warn':
      return t('actionWarn')
    case 'tarpit':
      return t('actionTarpit')
    case 'block':
      return t('actionBlock')
    default:
      return action
  }
}

function actionBadgeClass(action: string): string {
  if (action === 'allow') {
    return 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:border-emerald-500/30'
  }
  if (action === 'block') {
    return 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/10 dark:text-rose-300 dark:border-rose-500/30'
  }
  return 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:border-amber-500/30'
}

function onLocaleChange(event: Event) {
  const target = event.target as HTMLSelectElement
  setLocale(target.value as LocaleCode)
}

function renderChart() {
  if (!chartEl.value) return
  if (!chart) chart = echarts.init(chartEl.value)
  const isDark = resolvedTheme.value === 'dark'
  const total = totalDecisions.value

  if (total === 0) {
    chart.setOption(
      {
        backgroundColor: 'transparent',
        tooltip: { show: false },
        legend: {
          bottom: 0,
          textStyle: { color: isDark ? '#94a3b8' : '#475569' },
          data: [t('actionAllow'), t('actionTarpit'), t('actionBlock'), t('actionHoneyLoot')],
        },
        graphic: {
          type: 'text',
          left: 'center',
          top: '39%',
          style: {
            text: `0\n${t('chartEmpty')}`,
            textAlign: 'center',
            fill: isDark ? '#64748b' : '#94a3b8',
            fontSize: 13,
            fontWeight: 600,
            lineHeight: 20,
          },
        },
        series: [
          {
            name: t('chartSeriesName'),
            type: 'pie',
            radius: ['52%', '74%'],
            center: ['50%', '43%'],
            silent: true,
            label: { show: false },
            animation: false,
            itemStyle: { color: isDark ? '#1e293b' : '#e2e8f0' },
            data: [{ value: 1, name: t('chartEmpty') }],
          },
        ],
      },
      true,
    )
    return
  }

  chart.setOption(
    {
      backgroundColor: 'transparent',
      animationDurationUpdate: 250,
      tooltip: {
        show: true,
        trigger: 'item',
        backgroundColor: isDark ? '#0f172a' : '#ffffff',
        borderColor: isDark ? '#334155' : '#cbd5e1',
        textStyle: { color: isDark ? '#e2e8f0' : '#0f172a' },
      },
      legend: {
        bottom: 0,
        textStyle: { color: isDark ? '#94a3b8' : '#475569' },
      },
      graphic: {
        type: 'text',
        left: 'center',
        top: '39%',
        style: {
          text: String(total),
          textAlign: 'center',
          fill: isDark ? '#f1f5f9' : '#0f172a',
          fontSize: 22,
          fontWeight: 700,
        },
      },
      series: [
        {
          name: t('chartSeriesName'),
          type: 'pie',
          radius: ['52%', '74%'],
          center: ['50%', '43%'],
          itemStyle: {
            borderRadius: 6,
            borderColor: isDark ? '#0f172a' : '#ffffff',
            borderWidth: 2,
          },
          label: { color: isDark ? '#cbd5e1' : '#334155', fontSize: 11 },
          data: [
            { value: status.value.allowedTotal, name: t('actionAllow'), itemStyle: { color: '#10b981' } },
            { value: status.value.tarpittedTotal, name: t('actionTarpit'), itemStyle: { color: '#f59e0b' } },
            { value: status.value.blockedTotal, name: t('actionBlock'), itemStyle: { color: '#ef4444' } },
            { value: status.value.honeyLootHits, name: t('actionHoneyLoot'), itemStyle: { color: '#a855f7' } },
          ].filter((d) => d.value > 0),
        },
      ],
    },
    true,
  )
}

function handleResize() {
  chart?.resize()
}

async function refresh() {
  try {
    const [s, e, ti, bh] = await Promise.all([
      adapter.getStatus(),
      adapter.listEvents(50),
      adapter.getThreatIntel().catch(() => intel.value),
      adapter.listBundleHistory(6).catch(() => bundleHistory.value),
    ])
    status.value = s
    events.value = e
    intel.value = ti
    bundleHistory.value = bh
    renderChart()
  } catch (err) {
    feedback.value = { kind: 'sync', text: String(err) }
  }
}

async function triggerSimulate() {
  simulating.value = true
  try {
    const res = await adapter.simulateAttack()
    feedback.value = { kind: res.ok ? 'raw' : 'failed', text: res.message }
    await refresh()
  } finally {
    simulating.value = false
  }
}

async function triggerBroadcastReload() {
  const res = await adapter.broadcastReload()
  feedback.value = { kind: res.ok ? 'reloaded' : 'failed', text: res.message }
  await refresh()
}

async function isolateTarget(sidOverride?: string) {
  const sid = (sidOverride ?? isolateId.value).trim()
  if (!sid) return
  const res = await adapter.isolateSession(sid)
  feedback.value = { kind: res.ok ? 'raw' : 'failed', text: res.message }
  if (!sidOverride) isolateId.value = ''
  await refresh()
}

async function reloadBundle() {
  const res = await adapter.loadPolicy(bundlePath.value)
  feedback.value = { kind: res.ok ? 'reloaded' : 'failed', text: res.message }
  await refresh()
}

async function togglePanic() {
  const next = !status.value.panicEnabled
  const res = await adapter.setPanic(next, 'block_all')
  feedback.value = { kind: 'raw', text: res.message }
  await refresh()
}

function toggleEventDetail(ev: SecurityEvent) {
  selectedEvent.value = selectedEvent.value?.id === ev.id ? null : ev
}

watch([resolvedTheme, locale], () => {
  renderChart()
})

onMounted(() => {
  refresh()
  window.addEventListener('resize', handleResize)
  timer = window.setInterval(refresh, 3000)
})

onUnmounted(() => {
  window.removeEventListener('resize', handleResize)
  if (timer) window.clearInterval(timer)
  chart?.dispose()
})
</script>

<template>
  <div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 p-5 md:p-6 max-w-7xl mx-auto space-y-5 transition-colors duration-200">
    <!-- Top Header -->
    <header class="flex flex-wrap items-start lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-sky-500 to-emerald-500 flex items-center justify-center shadow-sm text-white shrink-0">
          <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <path d="m9 12 2 2 4-4" />
          </svg>
        </div>
        <div>
          <h1 class="text-xl md:text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <span>{{ t('appTitle') }}</span>
            <span class="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" aria-hidden="true"></span>
          </h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1">
            <span>
              {{ t('subtitleTransport') }}:
              <span class="text-emerald-600 dark:text-emerald-400 font-mono">{{ transportLabel }}</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {{ t('subtitleBundle') }}:
              <span class="text-sky-600 dark:text-sky-400 font-mono">{{ status.bundleVersion }}</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {{ t('subtitleMode') }}:
              <span class="text-amber-600 dark:text-amber-300 font-mono">{{ modeLabel }}</span>
            </span>
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <!-- 12-Language Selector -->
        <label class="sr-only" for="matesec-lang-select">{{ t('languageLabel') }}</label>
        <div class="relative flex items-center">
          <svg
            class="w-4 h-4 text-slate-500 dark:text-slate-400 absolute start-2.5 pointer-events-none"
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
            class="ps-8 pe-3 py-1.5 rounded-lg text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
          >
            <option v-for="opt in localeOptions" :key="opt.code" :value="opt.code">
              {{ opt.nativeName }}
            </option>
          </select>
        </div>

        <!-- Theme Switcher: Light / Dark / System -->
        <div
          class="inline-flex items-center rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 p-0.5"
          role="group"
          :aria-label="`${t('themeLight')} / ${t('themeDark')} / ${t('themeSystem')}`"
        >
          <button
            v-for="opt in themeOptions"
            :key="opt.value"
            type="button"
            @click="setTheme(opt.value)"
            :title="opt.label"
            :aria-pressed="theme === opt.value"
            :class="
              theme === opt.value
                ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
            "
            class="inline-flex items-center gap-1 px-2 py-1 rounded-md text-xs font-medium transition-colors"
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

        <button
          @click="triggerSimulate"
          :disabled="simulating"
          class="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 disabled:opacity-60 text-white text-xs font-medium transition-colors"
        >
          {{ t('simulateAttack') }}
        </button>

        <input
          v-model="bundlePath"
          class="bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 rounded-lg px-2.5 py-1.5 text-xs font-mono w-36 focus:outline-none focus:ring-2 focus:ring-sky-500"
          :placeholder="t('bundlePlaceholder')"
        />
        <button
          @click="reloadBundle"
          class="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium transition-colors"
        >
          {{ t('hotReload') }}
        </button>
        <button
          @click="togglePanic"
          :class="status.panicEnabled ? 'bg-emerald-600 hover:bg-emerald-500' : 'bg-rose-600 hover:bg-rose-500'"
          class="px-3 py-1.5 rounded-lg text-white text-xs font-medium transition-colors"
        >
          {{ status.panicEnabled ? t('panicDisable') : t('panicEnable') }}
        </button>
      </div>
    </header>

    <!-- Feedback Toast -->
    <div
      v-if="feedbackText"
      class="flex items-center justify-between gap-2 text-xs font-mono text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-slate-900/90 border border-amber-200 dark:border-amber-500/30 rounded-lg px-3 py-2"
    >
      <span>{{ feedbackText }}</span>
      <button @click="feedback = null" class="text-amber-600 dark:text-amber-400 hover:opacity-75 px-1">×</button>
    </div>

    <!-- KPI Strip -->
    <section class="grid grid-cols-2 md:grid-cols-6 gap-3.5">
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiRequests') }}</div>
        <div class="text-2xl font-bold mt-1 tabular-nums text-slate-900 dark:text-slate-100">{{ status.requestsTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiTarpitted') }}</div>
        <div class="text-2xl font-bold mt-1 tabular-nums text-amber-600 dark:text-amber-400">{{ status.tarpittedTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiBlocked') }}</div>
        <div class="text-2xl font-bold mt-1 tabular-nums text-rose-600 dark:text-rose-400">{{ status.blockedTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiHoneyLoot') }}</div>
        <div class="text-2xl font-bold mt-1 tabular-nums text-purple-600 dark:text-purple-400">{{ status.honeyLootHits }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiDlp') }}</div>
        <div class="text-2xl font-bold mt-1 tabular-nums text-sky-600 dark:text-sky-400">{{ status.dlpRedactionsTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiLatency') }}</div>
        <div class="text-2xl font-bold mt-1 tabular-nums text-emerald-600 dark:text-emerald-400">{{ status.avgDecisionUs }}µs</div>
        <div class="text-[11px] text-slate-500 tabular-nums">{{ t('kpiMaxLatency', { value: status.maxDecisionUs }) }}</div>
      </div>
    </section>

    <!-- Middle Row: Threat Intel + Active Containment & Signed Bundle History -->
    <section class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none space-y-3">
        <div class="flex items-center justify-between gap-2">
          <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100">{{ t('threatIntelTitle') }}</h2>
          <a
            href="/api/v1/report/markdown"
            target="_blank"
            rel="noopener"
            class="px-2.5 py-1 rounded-md text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors shrink-0"
          >
            {{ t('exportReport') }}
          </a>
        </div>
        <div class="flex items-center gap-2 text-xs">
          <span class="px-2 py-0.5 rounded-full border border-rose-200 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-300 font-mono">
            {{ t('kpiMcpGuard') }}: {{ status.mcpPoisoningBlocked }}
          </span>
          <span class="px-2 py-0.5 rounded-full border border-purple-200 dark:border-purple-500/30 bg-purple-50 dark:bg-purple-500/10 text-purple-700 dark:text-purple-300 font-mono">
            Honey-LOOT: {{ intel.honeyLootHits }}
          </span>
        </div>
        <div class="space-y-1.5 text-xs font-mono max-h-40 overflow-y-auto pe-1">
          <div
            v-for="(count, tech) in intel.byMitreTechnique"
            :key="tech"
            class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md bg-slate-50 dark:bg-slate-800/60"
          >
            <span class="text-sky-700 dark:text-sky-300 truncate">{{ tech }}</span>
            <span class="font-bold text-slate-700 dark:text-slate-200 tabular-nums">{{ count }}</span>
          </div>
          <div
            v-if="!Object.keys(intel.byMitreTechnique).length"
            class="text-slate-400 dark:text-slate-500 py-3"
          >
            {{ t('threatIntelEmpty') }}
          </div>
        </div>
      </div>

      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none lg:col-span-2 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100">{{ t('opsPanelTitle') }}</h2>
            <span class="px-2 py-0.5 rounded-full text-[11px] font-mono border border-emerald-200 dark:border-emerald-500/30 bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
              {{ t('connectedAgents') }}: {{ status.agentCount }}
            </span>
          </div>
          <button
            @click="triggerBroadcastReload"
            class="px-2.5 py-1 rounded-md text-[11px] font-medium bg-sky-50 dark:bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-500/30 hover:bg-sky-100 dark:hover:bg-sky-500/25 transition-colors"
          >
            {{ t('broadcastReload') }}
          </button>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <input
            v-model="isolateId"
            @keyup.enter="isolateTarget()"
            class="bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-lg px-3 py-1.5 text-xs font-mono flex-1 min-w-[200px] max-w-sm focus:outline-none focus:ring-2 focus:ring-amber-500"
            :placeholder="t('isolatePlaceholder')"
          />
          <button
            @click="isolateTarget()"
            class="px-3.5 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium transition-colors"
          >
            {{ t('isolateButton') }}
          </button>
        </div>

        <div class="pt-1 border-t border-slate-100 dark:border-slate-800">
          <div class="text-[11px] font-semibold uppercase tracking-wide text-slate-400 dark:text-slate-500 mb-2">
            {{ t('bundleHistoryTitle') }}
          </div>
          <div class="space-y-1.5 text-xs font-mono">
            <div
              v-for="b in bundleHistory"
              :key="b.etag"
              class="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-md bg-slate-50 dark:bg-slate-800/50"
            >
              <div class="flex items-center gap-2">
                <span class="font-semibold text-slate-800 dark:text-slate-100">{{ b.bundleId }}</span>
                <span class="text-sky-600 dark:text-sky-400">v{{ b.version }}</span>
                <span class="text-slate-400">({{ t('rulesCount', { count: b.ruleCount }) }})</span>
              </div>
              <span class="text-[11px] text-slate-500 dark:text-slate-400">{{ b.etag }}</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Bottom Row: Decision Chart + Interactive OCSF Events -->
    <section class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100 mb-2">{{ t('chartTitle') }}</h2>
        <div ref="chartEl" class="h-64 w-full"></div>
      </div>

      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none lg:col-span-2 flex flex-col gap-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100">{{ t('eventsTitle') }}</h2>
          <div class="flex flex-wrap items-center gap-2">
            <div class="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-950 p-0.5 text-[11px]">
              <button
                v-for="f in (['all', 'tarpit', 'block', 'allow'] as const)"
                :key="f"
                @click="actionFilter = f"
                :class="
                  actionFilter === f
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-500 dark:text-slate-400'
                "
                class="px-2 py-0.5 rounded font-medium transition-colors"
              >
                {{ f === 'all' ? t('filterAll') : formatAction(f) }}
              </button>
            </div>
            <input
              v-model="searchQuery"
              class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-lg px-2.5 py-1 text-xs w-48 focus:outline-none focus:ring-2 focus:ring-sky-500"
              :placeholder="t('searchEventsPlaceholder')"
            />
          </div>
        </div>

        <div class="overflow-x-auto max-h-72 overflow-y-auto">
          <table class="w-full text-start text-xs font-mono">
            <thead class="text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 sticky top-0 bg-white dark:bg-slate-900">
              <tr>
                <th class="py-2 pe-3 text-start">{{ t('colAction') }}</th>
                <th class="py-2 pe-3 text-start">{{ t('colStage') }}</th>
                <th class="py-2 pe-3 text-start">{{ t('colPathMcp') }}</th>
                <th class="py-2 pe-3 text-start">{{ t('colSession') }}</th>
                <th class="py-2 pe-3 text-start">{{ t('colLatency') }}</th>
                <th class="py-2 pe-3 text-start">{{ t('colMitre') }}</th>
                <th class="py-2 text-start">{{ t('colRules') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="ev in filteredEvents"
                :key="ev.id"
                @click="toggleEventDetail(ev)"
                :class="selectedEvent?.id === ev.id ? 'bg-sky-50/70 dark:bg-sky-500/10' : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'"
                class="border-b border-slate-100 dark:border-slate-800/60 cursor-pointer transition-colors"
              >
                <td class="py-2 pe-3">
                  <span class="px-1.5 py-0.5 rounded border text-[10px] font-semibold uppercase" :class="actionBadgeClass(ev.action)">
                    {{ formatAction(ev.action) }}
                  </span>
                </td>
                <td class="py-2 pe-3 text-slate-600 dark:text-slate-300">{{ ev.stage }}</td>
                <td class="py-2 pe-3 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                  {{ ev.path }}
                  <span v-if="ev.mcpTool" class="text-sky-600 dark:text-sky-400">[{{ ev.mcpTool }}]</span>
                </td>
                <td class="py-2 pe-3 text-slate-500 dark:text-slate-400">{{ ev.sessionId }}</td>
                <td class="py-2 pe-3 text-emerald-600 dark:text-emerald-300 tabular-nums">{{ ev.latencyUs }}µs</td>
                <td class="py-2 pe-3 text-sky-600 dark:text-sky-300 whitespace-nowrap">{{ ev.mitreTechnique || ev.owaspLlm || '-' }}</td>
                <td class="py-2 text-purple-600 dark:text-purple-300 whitespace-nowrap">{{ ev.matchedRules.join(', ') || '-' }}</td>
              </tr>
              <tr v-if="!filteredEvents.length">
                <td colspan="7" class="py-8 text-center text-slate-400 dark:text-slate-500">
                  {{ t('eventsEmpty') }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Expandable OCSF Event Detail Drawer -->
        <div
          v-if="selectedEvent"
          class="rounded-lg border border-sky-200 dark:border-sky-500/30 bg-sky-50/50 dark:bg-slate-950 p-3 text-xs space-y-2"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="font-semibold text-slate-800 dark:text-slate-100">
              {{ t('eventDetailTitle') }} — <span class="font-mono text-sky-600 dark:text-sky-400">{{ selectedEvent.id }}</span>
            </span>
            <button
              @click="isolateTarget(selectedEvent.sessionId)"
              class="px-2.5 py-1 rounded-md bg-amber-600 hover:bg-amber-500 text-white text-[11px] font-medium"
            >
              {{ t('isolateThisSession') }} ({{ selectedEvent.sessionId }})
            </button>
          </div>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-2 font-mono text-[11px] text-slate-600 dark:text-slate-300">
            <div><span class="text-slate-400">MITRE:</span> {{ selectedEvent.mitreTactic || '-' }} / {{ selectedEvent.mitreTechnique || '-' }}</div>
            <div><span class="text-slate-400">OWASP:</span> {{ selectedEvent.owaspLlm || '-' }}</div>
            <div><span class="text-slate-400">Rules:</span> {{ selectedEvent.matchedRules.join(', ') || '-' }}</div>
          </div>
          <div v-if="selectedEvent.reason" class="text-[11px] text-slate-600 dark:text-slate-400">
            {{ selectedEvent.reason }}
          </div>
        </div>
      </div>
    </section>
  </div>
</template>
