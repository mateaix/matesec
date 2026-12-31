<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { Search } from '@element-plus/icons-vue'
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
import { ELEMENT_LOCALE_MAP } from './i18n/elementLocale'

const adapter = createTransportAdapter()
const { theme, resolvedTheme, setTheme } = useTheme()
const { locale, setLocale, localeOptions, t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()

const elLocale = computed(() => ELEMENT_LOCALE_MAP[locale.value] ?? ELEMENT_LOCALE_MAP.en)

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
const detailDrawerOpen = ref(false)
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

const actionFilterOptions = computed<{ value: 'all' | 'tarpit' | 'block' | 'allow'; label: string }[]>(() => [
  { value: 'all', label: t('filterAll') },
  { value: 'tarpit', label: localizeAction('tarpit') },
  { value: 'block', label: localizeAction('block') },
  { value: 'allow', label: localizeAction('allow') },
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

function actionTagType(action: string): 'success' | 'danger' | 'warning' | 'info' {
  if (action === 'allow') return 'success'
  if (action === 'block') return 'danger'
  if (action === 'honey_loot' || action === 'honeyloot') return 'info'
  return 'warning'
}

function isAgentOnline(lastHeartbeatMs: number): boolean {
  if (!lastHeartbeatMs) return false
  return Date.now() - lastHeartbeatMs < 60_000
}

function handleLocaleChange(val: string | number) {
  setLocale(val as LocaleCode)
}

function handleThemeChange(val: string | number) {
  setTheme(val as ThemePreference)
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

function openEventDetail(ev: SecurityEvent) {
  selectedEvent.value = ev
  detailDrawerOpen.value = true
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
  <el-config-provider :locale="elLocale">
    <div
      class="min-h-screen lg:h-screen lg:overflow-hidden flex flex-col lg:flex-row"
      style="background-color: var(--bg-canvas); color: var(--text-primary)"
    >
      <!-- Left Navigation Rail -->
      <SidebarNav
        :active-view="activeView"
        :status="status"
        :mode-label="modeLabel"
        :transport-label="transportLabel"
        @select="activeView = $event"
      />

      <!-- Main Workspace Column -->
      <div class="flex-1 min-w-0 flex flex-col lg:h-full lg:overflow-hidden">
        <!-- Fixed Single-Line Top Bar (exact 64px height matching SidebarBrand) -->
        <header
          class="min-h-16 lg:h-16 shrink-0 px-5 md:px-7 py-2.5 lg:py-0 hairline-b box-border flex flex-wrap items-center justify-between gap-3"
          style="background-color: var(--bg-surface)"
        >
          <h1 class="text-base md:text-lg font-semibold tracking-tight truncate" style="color: var(--text-primary)">
            {{ viewTitle }}
          </h1>

          <div class="flex flex-wrap items-center gap-2.5">
            <el-button
              type="primary"
              size="small"
              :loading="simulating"
              @click="triggerSimulate"
            >
              {{ simulating ? t('simulating') : t('simulateAttack') }}
            </el-button>

            <el-select
              :model-value="locale"
              size="small"
              class="!w-32"
              :aria-label="t('languageLabel')"
              @change="handleLocaleChange"
            >
              <el-option
                v-for="opt in localeOptions"
                :key="opt.code"
                :label="opt.nativeName"
                :value="opt.code"
              />
            </el-select>

            <el-segmented
              :model-value="theme"
              :options="themeOptions"
              size="small"
              :aria-label="t('themeGroupLabel')"
              @change="handleThemeChange"
            />
          </div>
        </header>

        <!-- Scrollable Content Container -->
        <div class="flex-1 lg:overflow-y-auto min-h-0">
          <main class="p-5 md:p-7 space-y-6 max-w-[1440px] w-full mx-auto">
            <!-- Feedback Alert -->
            <el-alert
              v-if="feedback"
              :title="feedbackText"
              :type="feedback.tone === 'error' ? 'error' : feedback.tone === 'warn' ? 'warning' : 'success'"
              show-icon
              closable
              @close="feedback = null"
            />

            <!-- VIEW 1: OVERVIEW -->
            <template v-if="activeView === 'overview'">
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

              <!-- Threat Intelligence Table (Element Plus) -->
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
                  <el-button
                    tag="a"
                    href="/api/v1/report/markdown"
                    target="_blank"
                    rel="noopener"
                    size="small"
                  >
                    {{ t('exportReport') }}
                  </el-button>
                </div>

                <el-table
                  :data="intelRows"
                  size="small"
                  :empty-text="t('threatIntelEmpty')"
                  style="width: 100%"
                >
                  <el-table-column :label="t('colFramework')" width="180">
                    <template #default="{ row }">
                      <el-tag
                        size="small"
                        effect="plain"
                        :type="row.isMitre ? 'info' : 'warning'"
                      >
                        {{ row.framework }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colTechnique')" min-width="240">
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-primary)">{{ row.name }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colHits')" width="120" align="right">
                    <template #default="{ row }">
                      <span class="font-semibold tabular-nums" style="color: var(--text-primary)">
                        {{ formatNumber(row.count) }}
                      </span>
                    </template>
                  </el-table-column>
                </el-table>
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
                  <div class="flex flex-wrap items-center gap-2.5">
                    <el-segmented
                      v-model="actionFilter"
                      :options="actionFilterOptions"
                      size="small"
                    />
                    <el-input
                      v-model="searchQuery"
                      size="small"
                      clearable
                      :prefix-icon="Search"
                      class="!w-60 max-w-full"
                      :placeholder="t('searchEventsPlaceholder')"
                    />
                  </div>
                </div>

                <el-table
                  :data="filteredEvents"
                  size="small"
                  highlight-current-row
                  :empty-text="t('eventsEmpty')"
                  style="width: 100%"
                  row-class-name="cursor-pointer"
                  @row-click="openEventDetail"
                >
                  <el-table-column :label="t('colTime')" width="84">
                    <template #default="{ row }">
                      <span class="font-mono-tech tabular-nums" style="color: var(--text-muted)">
                        {{ formatTime(row.timeMs) }}
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colAction')" width="96">
                    <template #default="{ row }">
                      <el-tag size="small" effect="light" :type="actionTagType(row.action)">
                        {{ localizeAction(row.action) }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colStage')" min-width="115" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span style="color: var(--text-secondary)">{{ localizeStage(row.stage) }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colPathMcp')" min-width="155" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-primary)">
                        {{ row.path }}
                        <span v-if="row.mcpTool" style="color: var(--accent-text)"> [{{ row.mcpTool }}]</span>
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colSession')" width="112" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-muted)">{{ row.sessionId }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colLatency')" width="78" align="right">
                    <template #default="{ row }">
                      <span class="font-mono-tech tabular-nums" style="color: var(--status-allow)">
                        {{ formatNumber(row.latencyUs) }}µs
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colMitre')" min-width="120" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--status-dlp)">
                        {{ row.mitreTechnique || row.owaspLlm || t('notAvailable') }}
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colRules')" min-width="135" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--status-honey)">
                        {{ row.matchedRules.join(', ') || t('notAvailable') }}
                      </span>
                    </template>
                  </el-table-column>
                </el-table>
              </section>

              <!-- Event Detail Drawer (Element Plus) -->
              <el-drawer
                v-model="detailDrawerOpen"
                :title="t('eventDetailTitle')"
                size="460px"
              >
                <el-descriptions v-if="selectedEvent" :column="1" border size="small">
                  <el-descriptions-item :label="t('detailId')">
                    <span class="font-mono-tech break-all">{{ selectedEvent.id }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailTime')">
                    <span class="tabular-nums">{{ formatTime(selectedEvent.timeMs, true) }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('colAction')">
                    <el-tag size="small" effect="light" :type="actionTagType(selectedEvent.action)">
                      {{ localizeAction(selectedEvent.action) }}
                    </el-tag>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailSession')">
                    <span class="font-mono-tech">{{ selectedEvent.sessionId }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailMethodPath')">
                    <span class="font-mono-tech break-all">{{ selectedEvent.method }} {{ selectedEvent.path }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailMcpTool')">
                    <span class="font-mono-tech">{{ selectedEvent.mcpTool || t('notAvailable') }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailMitre')">
                    <span class="font-mono-tech" style="color: var(--status-dlp)">
                      {{ selectedEvent.mitreTactic || t('notAvailable') }} / {{ selectedEvent.mitreTechnique || t('notAvailable') }}
                    </span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailOwasp')">
                    <span class="font-mono-tech" style="color: var(--status-honey)">
                      {{ selectedEvent.owaspLlm || t('notAvailable') }}
                    </span>
                  </el-descriptions-item>
                  <el-descriptions-item :label="t('detailRules')">
                    <span class="font-mono-tech">{{ selectedEvent.matchedRules.join(', ') || t('notAvailable') }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item v-if="selectedEvent.reason" :label="t('detailReason')">
                    {{ selectedEvent.reason }}
                  </el-descriptions-item>
                </el-descriptions>

                <template #footer>
                  <div class="flex items-center justify-end gap-2">
                    <el-button size="small" @click="detailDrawerOpen = false">
                      {{ t('eventDetailClose') }}
                    </el-button>
                    <el-button
                      v-if="selectedEvent"
                      type="primary"
                      size="small"
                      @click="isolateTarget(selectedEvent.sessionId)"
                    >
                      {{ t('isolateThisSession') }}
                    </el-button>
                  </div>
                </template>
              </el-drawer>
            </template>

            <!-- VIEW 3: POLICY & FLEET -->
            <template v-else>
              <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <!-- Live Rule Updates -->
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
                      <el-input
                        v-model="bundlePath"
                        size="small"
                        class="flex-1 min-w-[180px]"
                        :placeholder="t('bundlePlaceholder')"
                      />
                      <el-button type="primary" size="small" @click="reloadBundle">
                        {{ t('hotReload') }}
                      </el-button>
                      <el-button size="small" @click="triggerBroadcastReload">
                        {{ t('broadcastReload') }}
                      </el-button>
                    </div>
                  </div>
                </div>

                <!-- Session Ban & Emergency Stop -->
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
                      <el-input
                        v-model="isolateId"
                        size="small"
                        class="flex-1 min-w-[180px]"
                        :placeholder="t('isolatePlaceholder')"
                        @keyup.enter="isolateTarget()"
                      />
                      <el-button type="warning" plain size="small" @click="isolateTarget()">
                        {{ t('isolateButton') }}
                      </el-button>
                    </div>

                    <div class="pt-4 hairline-t space-y-3">
                      <div>
                        <div class="text-xs font-semibold" style="color: var(--text-primary)">
                          {{ t('panicLabel') }}
                        </div>
                        <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                          {{ t('panicDescription') }}
                        </p>
                      </div>
                      <el-button
                        :type="status.panicEnabled ? 'success' : 'danger'"
                        plain
                        size="small"
                        @click="togglePanic"
                      >
                        {{ status.panicEnabled ? t('panicDisable') : t('panicEnable') }}
                      </el-button>
                    </div>
                  </div>
                </div>
              </section>

              <!-- Rule Release History (Element Plus) -->
              <section class="surface-panel rounded-lg overflow-hidden">
                <div class="px-5 py-3.5 hairline-b">
                  <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                    {{ t('bundleHistoryTitle') }}
                  </h2>
                </div>
                <el-table
                  :data="bundleHistory"
                  size="small"
                  :empty-text="t('bundleHistoryEmpty')"
                  style="width: 100%"
                >
                  <el-table-column :label="t('colBundleId')" min-width="150">
                    <template #default="{ row }">
                      <span class="font-mono-tech font-medium" style="color: var(--text-primary)">{{ row.bundleId }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colVersion')" width="96">
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--accent-text)">v{{ row.version }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colRulesCount')" width="96" align="right">
                    <template #default="{ row }">
                      {{ t('rulesCount', { count: formatNumber(row.ruleCount) }) }}
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colEtag')" min-width="170" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-muted)">{{ row.etag }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colDigest')" min-width="150" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-muted)">
                        {{ row.sha256 ? row.sha256.slice(0, 16) : t('notAvailable') }}
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colPublishedAt')" width="150" align="right">
                    <template #default="{ row }">
                      <span class="tabular-nums" style="color: var(--text-muted)">
                        {{ formatTime(row.createdAtMs, true) }}
                      </span>
                    </template>
                  </el-table-column>
                </el-table>
              </section>

              <!-- Connected Nodes (Element Plus) -->
              <section class="surface-panel rounded-lg overflow-hidden">
                <div class="px-5 py-3.5 hairline-b">
                  <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
                    {{ t('fleetTitle') }}
                  </h2>
                  <p class="text-xs mt-0.5" style="color: var(--text-muted)">
                    {{ t('fleetSubtitle') }}
                  </p>
                </div>
                <el-table
                  :data="agents"
                  size="small"
                  :empty-text="t('fleetEmpty')"
                  style="width: 100%"
                >
                  <el-table-column :label="t('colAgentId')" min-width="140">
                    <template #default="{ row }">
                      <span class="font-mono-tech font-medium" style="color: var(--text-primary)">{{ row.agentId }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colHostname')" min-width="140" show-overflow-tooltip>
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-secondary)">{{ row.hostname || t('notAvailable') }}</span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colPlatform')" width="130">
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--text-muted)">
                        {{ row.os || '-' }} / {{ row.arch || '-' }}
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colAgentBundle')" width="100">
                    <template #default="{ row }">
                      <span class="font-mono-tech" style="color: var(--accent-text)">
                        {{ row.activeBundleVersion || t('notAvailable') }}
                      </span>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colAgentMode')" width="100">
                    <template #default="{ row }">
                      <el-tag
                        size="small"
                        effect="light"
                        :type="isAgentOnline(row.lastHeartbeatMs) ? 'success' : 'info'"
                      >
                        {{ isAgentOnline(row.lastHeartbeatMs) ? t('agentOnline') : t('agentStale') }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column :label="t('colHeartbeat')" width="150" align="right">
                    <template #default="{ row }">
                      <span class="tabular-nums" style="color: var(--text-muted)">
                        {{ formatTime(row.lastHeartbeatMs, true) }}
                      </span>
                    </template>
                  </el-table-column>
                </el-table>
              </section>
            </template>
          </main>
        </div>
      </div>
    </div>
  </el-config-provider>
</template>
