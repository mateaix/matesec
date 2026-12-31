<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { createTransportAdapter, type NodeStatus, type SecurityEvent, type ThreatIntelSummary } from './transport/adapter'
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
const bundlePath = ref('bundles/default')
const isolateId = ref('')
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

function onLocaleChange(event: Event) {
  const target = event.target as HTMLSelectElement
  setLocale(target.value as LocaleCode)
}

function renderChart() {
  if (!chartEl.value) return
  if (!chart) chart = echarts.init(chartEl.value)
  const isDark = resolvedTheme.value === 'dark'
  chart.setOption({
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'item',
      backgroundColor: isDark ? '#0f172a' : '#ffffff',
      borderColor: isDark ? '#334155' : '#cbd5e1',
      textStyle: { color: isDark ? '#e2e8f0' : '#0f172a' },
    },
    legend: {
      bottom: 0,
      textStyle: { color: isDark ? '#94a3b8' : '#475569' },
    },
    series: [
      {
        name: t('chartSeriesName'),
        type: 'pie',
        radius: ['48%', '72%'],
        itemStyle: {
          borderRadius: 6,
          borderColor: isDark ? '#0f172a' : '#ffffff',
          borderWidth: 2,
        },
        label: { color: isDark ? '#cbd5e1' : '#334155' },
        data: [
          { value: status.value.allowedTotal, name: t('actionAllow'), itemStyle: { color: '#10b981' } },
          { value: status.value.tarpittedTotal, name: t('actionTarpit'), itemStyle: { color: '#f59e0b' } },
          { value: status.value.blockedTotal, name: t('actionBlock'), itemStyle: { color: '#ef4444' } },
          { value: status.value.honeyLootHits, name: t('actionHoneyLoot'), itemStyle: { color: '#a855f7' } },
        ],
      },
    ],
  })
}

function handleResize() {
  chart?.resize()
}

async function refresh() {
  try {
    const [s, e, ti] = await Promise.all([
      adapter.getStatus(),
      adapter.listEvents(30),
      adapter.getThreatIntel().catch(() => intel.value),
    ])
    status.value = s
    events.value = e
    intel.value = ti
    renderChart()
  } catch (err) {
    feedback.value = { kind: 'sync', text: String(err) }
  }
}

async function isolateTarget() {
  const sid = isolateId.value.trim()
  if (!sid) return
  const res = await adapter.isolateSession(sid)
  feedback.value = { kind: res.ok ? 'raw' : 'failed', text: res.message }
  isolateId.value = ''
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
  <div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 p-6 max-w-7xl mx-auto space-y-6 transition-colors duration-200">
    <header class="flex flex-wrap items-start lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
      <div>
        <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          {{ t('appTitle') }}
        </h1>
        <p class="text-xs text-slate-500 dark:text-slate-400 mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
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
            class="ps-8 pe-3 py-1.5 rounded-md text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
          >
            <option v-for="opt in localeOptions" :key="opt.code" :value="opt.code">
              {{ opt.nativeName }}
            </option>
          </select>
        </div>

        <!-- Theme Switcher: Light / Dark / System -->
        <div
          class="inline-flex items-center rounded-md border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 p-0.5"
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
            class="inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-medium transition-colors"
          >
            <!-- Sun -->
            <svg
              v-if="opt.value === 'light'"
              class="w-3.5 h-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <circle cx="12" cy="12" r="4" />
              <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
            </svg>
            <!-- Moon -->
            <svg
              v-else-if="opt.value === 'dark'"
              class="w-3.5 h-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
            </svg>
            <!-- System Monitor -->
            <svg
              v-else
              class="w-3.5 h-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <rect x="2" y="3" width="20" height="14" rx="2" />
              <path d="M8 21h8M12 17v4" />
            </svg>
            <span class="hidden sm:inline">{{ opt.label }}</span>
          </button>
        </div>

        <input
          v-model="bundlePath"
          class="bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 rounded-md px-3 py-1.5 text-sm font-mono w-48 focus:outline-none focus:ring-2 focus:ring-sky-500"
          :placeholder="t('bundlePlaceholder')"
        />
        <button
          @click="reloadBundle"
          class="px-3 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium transition-colors"
        >
          {{ t('hotReload') }}
        </button>
        <button
          @click="togglePanic"
          :class="status.panicEnabled ? 'bg-emerald-600 hover:bg-emerald-500' : 'bg-rose-600 hover:bg-rose-500'"
          class="px-3 py-1.5 rounded-md text-white text-sm font-medium transition-colors"
        >
          {{ status.panicEnabled ? t('panicDisable') : t('panicEnable') }}
        </button>
      </div>
    </header>

    <div
      v-if="feedbackText"
      class="text-xs font-mono text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-slate-900/80 border border-amber-200 dark:border-slate-800 rounded px-3 py-2"
    >
      {{ feedbackText }}
    </div>

    <section class="grid grid-cols-2 md:grid-cols-6 gap-4">
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiRequests') }}</div>
        <div class="text-2xl font-bold mt-1 text-slate-900 dark:text-slate-100">{{ status.requestsTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiTarpitted') }}</div>
        <div class="text-2xl font-bold text-amber-600 dark:text-amber-400 mt-1">{{ status.tarpittedTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiBlocked') }}</div>
        <div class="text-2xl font-bold text-rose-600 dark:text-rose-400 mt-1">{{ status.blockedTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiHoneyLoot') }}</div>
        <div class="text-2xl font-bold text-purple-600 dark:text-purple-400 mt-1">{{ status.honeyLootHits }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiDlp') }}</div>
        <div class="text-2xl font-bold text-sky-600 dark:text-sky-400 mt-1">{{ status.dlpRedactionsTotal }}</div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <div class="text-xs text-slate-500 dark:text-slate-400">{{ t('kpiLatency') }}</div>
        <div class="text-2xl font-bold text-emerald-600 dark:text-emerald-400 mt-1">{{ status.avgDecisionUs }}µs</div>
        <div class="text-[11px] text-slate-500">{{ t('kpiMaxLatency', { value: status.maxDecisionUs }) }}</div>
      </div>
    </section>

    <section class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none space-y-3">
        <div class="flex items-center justify-between gap-2">
          <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100">{{ t('threatIntelTitle') }}</h2>
          <a
            href="/api/v1/report/markdown"
            target="_blank"
            rel="noopener"
            class="px-2 py-1 rounded text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
          >
            {{ t('exportReport') }}
          </a>
        </div>
        <div class="text-xs text-slate-500 dark:text-slate-400">
          {{ t('kpiMcpGuard') }}: <span class="font-mono font-bold text-rose-600 dark:text-rose-400">{{ status.mcpPoisoningBlocked }}</span>
        </div>
        <div class="space-y-1.5 text-xs font-mono">
          <div
            v-for="(count, tech) in intel.byMitreTechnique"
            :key="tech"
            class="flex items-center justify-between gap-2 px-2 py-1 rounded bg-slate-50 dark:bg-slate-800/60"
          >
            <span class="text-sky-700 dark:text-sky-300 truncate">{{ tech }}</span>
            <span class="font-bold text-slate-700 dark:text-slate-200">{{ count }}</span>
          </div>
          <div
            v-if="!Object.keys(intel.byMitreTechnique).length"
            class="text-slate-400 dark:text-slate-500 py-2"
          >
            {{ t('threatIntelEmpty') }}
          </div>
        </div>
      </div>

      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none lg:col-span-2 flex flex-col justify-center gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <input
            v-model="isolateId"
            class="bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-md px-3 py-1.5 text-xs font-mono w-56 focus:outline-none focus:ring-2 focus:ring-amber-500"
            :placeholder="t('isolatePlaceholder')"
          />
          <button
            @click="isolateTarget"
            class="px-3 py-1.5 rounded-md bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium transition-colors"
          >
            {{ t('isolateButton') }}
          </button>
        </div>
      </div>
    </section>

    <section class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none">
        <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100 mb-2">{{ t('chartTitle') }}</h2>
        <div ref="chartEl" class="h-64 w-full"></div>
      </div>
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm dark:shadow-none lg:col-span-2 overflow-auto">
        <h2 class="text-sm font-semibold text-slate-800 dark:text-slate-100 mb-3">{{ t('eventsTitle') }}</h2>
        <table class="w-full text-start text-xs font-mono">
          <thead class="text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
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
            <tr v-for="ev in events" :key="ev.id" class="border-b border-slate-100 dark:border-slate-800/60">
              <td
                class="py-2 pe-3 font-semibold"
                :class="{
                  'text-emerald-600 dark:text-emerald-400': ev.action === 'allow',
                  'text-amber-600 dark:text-amber-400': ev.action === 'tarpit' || ev.action === 'warn',
                  'text-rose-600 dark:text-rose-400': ev.action === 'block',
                }"
              >
                {{ formatAction(ev.action) }}
              </td>
              <td class="py-2 pe-3 text-slate-600 dark:text-slate-300">{{ ev.stage }}</td>
              <td class="py-2 pe-3 text-slate-800 dark:text-slate-200">
                {{ ev.path }}
                <span v-if="ev.mcpTool" class="text-sky-600 dark:text-sky-400">[{{ ev.mcpTool }}]</span>
              </td>
              <td class="py-2 pe-3 text-slate-500 dark:text-slate-400">{{ ev.sessionId }}</td>
              <td class="py-2 pe-3 text-emerald-600 dark:text-emerald-300">{{ ev.latencyUs }}µs</td>
              <td class="py-2 pe-3 text-sky-600 dark:text-sky-300">{{ ev.mitreTechnique || ev.owaspLlm || '-' }}</td>
              <td class="py-2 text-purple-600 dark:text-purple-300">{{ ev.matchedRules.join(', ') || '-' }}</td>
            </tr>
            <tr v-if="!events.length">
              <td colspan="7" class="py-6 text-center text-slate-400 dark:text-slate-500">
                {{ t('eventsEmpty') }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>
