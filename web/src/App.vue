<script setup lang="ts">
import { computed, defineAsyncComponent, nextTick, onMounted, onUnmounted, ref } from 'vue'
import AppShell from './components/layout/AppShell.vue'
import TopNavBar from './components/layout/TopNavBar.vue'
import SidebarNav, { type ConsoleView } from './components/layout/sidebar/SidebarNav.vue'
import FeedbackBanner from './components/common/FeedbackBanner.vue'
import GlobalSearchDialog from './components/common/GlobalSearchDialog.vue'
import AdminAuthDialog from './components/controls/AdminAuthDialog.vue'
import OverviewView from './views/OverviewView.vue'
import {
  createTransportAdapter,
  type AgentNodeItem,
  type BundleHistoryItem,
  type HostTelemetrySnapshot,
  type NodeStatus,
  type SecurityEvent,
  type ThreatIntelSummary,
} from './transport/adapter'
import { useTheme } from './composables/useTheme'
import { checkAuthStatus } from './composables/useAdminAuth'
import { parsePathname, syncUrl, type StudioTab } from './composables/useConsoleRoute'
import { useI18n, type Messages } from './i18n'
import { ELEMENT_LOCALE_MAP } from './i18n/elementLocale'
import { computeEventSeverity } from './utils/security'

const HostMonitorView = defineAsyncComponent(() => import('./views/HostMonitorView.vue'))
const EventsView = defineAsyncComponent(() => import('./views/EventsView.vue'))
const IncidentDetailView = defineAsyncComponent(() => import('./views/IncidentDetailView.vue'))
const AgentStudioView = defineAsyncComponent(() => import('./views/AgentStudioView.vue'))
const PolicyView = defineAsyncComponent(() => import('./views/PolicyView.vue'))

const adapter = createTransportAdapter()
const { locale, t } = useI18n()
const { toggleTheme } = useTheme()

const elLocale = computed(() => ELEMENT_LOCALE_MAP[locale.value] ?? ELEMENT_LOCALE_MAP.en)
const initialRoute = typeof window !== 'undefined'
  ? parsePathname(window.location.pathname)
  : { view: 'overview' as ConsoleView, agentTab: 'experts' as StudioTab, incidentId: null }

const activeView = ref<ConsoleView>(initialRoute.view)
const agentsInitialTab = ref<StudioTab>(initialRoute.agentTab)
const pendingIncidentId = ref<string | null>(initialRoute.incidentId)
const activeModelLabel = ref('matesec-l3-guard')
const selectedIncident = ref<SecurityEvent | null>(null)
const simulating = ref(false)
const searchOpen = ref(false)
const mobileNavOpen = ref(false)
const sidebarCollapsed = ref(
  typeof window !== 'undefined' ? localStorage.getItem('matesec.sidebar_collapsed') === '1' : false,
)
const feedback = ref<{ tone: 'ok' | 'warn' | 'error'; key: keyof Messages; params?: Record<string, string | number> } | null>(null)
const feedbackText = computed(() => (feedback.value ? t(feedback.value.key, feedback.value.params) : ''))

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
const hostTelemetry = ref<HostTelemetrySnapshot[]>([])
const intel = ref<ThreatIntelSummary>({
  totalEventsAnalyzed: 0,
  honeyLootHits: 0,
  byMitreTechnique: {},
  byOwaspLlm: {},
  byAction: {},
})
const bundleHistory = ref<BundleHistoryItem[]>([])

let timer: number | undefined

const highRiskCount = computed(
  () => events.value.filter((e) => {
    const s = computeEventSeverity(e)
    return s === 'critical' || s === 'high'
  }).length,
)

const hostRiskCount = computed(() => {
  const h = hostTelemetry.value[0]
  if (!h) return 0
  return (
    h.listeners.filter((l) => l.risk === 'high').length +
    h.outbound.filter((o) => o.risk === 'critical' || o.risk === 'high').length +
    h.integrity.open_cred_handles.filter((c) => !c.trusted).length
  )
})

const transportLabel = computed(() =>
  status.value.transport === 'tauri-ipc' ? t('transportTauri') : t('transportHttp'),
)

const modeLabel = computed(() => {
  switch (status.value.mode) {
    case 'active': return t('modeActive')
    case 'monitor': return t('modeMonitor')
    case 'panic_block_all':
    case 'block_all': return t('modePanicBlockAll')
    case 'panic_passthrough':
    case 'passthrough': return t('modePanicPassthrough')
    case 'hub-control': return t('modeHubControl')
    case 'loading': return t('modeLoading')
    default: return status.value.mode
  }
})

function currentRoute(view: ConsoleView = activeView.value) {
  return {
    view,
    agentTab: agentsInitialTab.value,
    incidentId: view === 'incident' ? (selectedIncident.value?.id ?? pendingIncidentId.value) : null,
  }
}

function selectView(view: ConsoleView) {
  activeView.value = view
  mobileNavOpen.value = false
  if (view === 'overview') refreshModelLabel()
  syncUrl(currentRoute(view))
}

function openModelsStudio() {
  agentsInitialTab.value = 'models'
  activeView.value = 'agents'
  mobileNavOpen.value = false
  syncUrl({ view: 'agents', agentTab: 'models', incidentId: null })
}

function handleAgentTabChange(tab: StudioTab) {
  agentsInitialTab.value = tab
  if (activeView.value === 'agents') {
    syncUrl({ view: 'agents', agentTab: tab, incidentId: null })
  }
}

function openIncident(ev: SecurityEvent) {
  selectedIncident.value = ev
  pendingIncidentId.value = ev.id
  activeView.value = 'incident'
  mobileNavOpen.value = false
  syncUrl({ view: 'incident', agentTab: agentsInitialTab.value, incidentId: ev.id })
}

function toggleSidebarCollapse() {
  sidebarCollapsed.value = !sidebarCollapsed.value
  try {
    localStorage.setItem('matesec.sidebar_collapsed', sidebarCollapsed.value ? '1' : '0')
  } catch {
    // ignore storage errors
  }
  nextTick(() => {
    window.setTimeout(() => window.dispatchEvent(new Event('resize')), 220)
  })
}

function onPopState() {
  const next = parsePathname(window.location.pathname)
  activeView.value = next.view
  agentsInitialTab.value = next.agentTab
  pendingIncidentId.value = next.incidentId
  if (next.view === 'incident' && next.incidentId) {
    selectedIncident.value = events.value.find((e) => e.id === next.incidentId) ?? selectedIncident.value
  }
  if (next.view === 'overview') refreshModelLabel()
}

function onGlobalKeydown(e: KeyboardEvent) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    searchOpen.value = !searchOpen.value
  }
}

async function refresh() {
  try {
    const [s, e, ti, bh, ag, ht] = await Promise.all([
      adapter.getStatus(),
      adapter.listEvents(80),
      adapter.getThreatIntel().catch(() => intel.value),
      adapter.listBundleHistory(10).catch(() => bundleHistory.value),
      adapter.listAgents().catch(() => agents.value),
      adapter.getHostTelemetry().catch(() => ({ hosts: hostTelemetry.value, server_time_ms: Date.now() })),
    ])
    status.value = s
    events.value = e
    intel.value = ti
    bundleHistory.value = bh
    agents.value = ag
    hostTelemetry.value = ht.hosts
    if (pendingIncidentId.value && (!selectedIncident.value || selectedIncident.value.id !== pendingIncidentId.value)) {
      const matched = e.find((ev) => ev.id === pendingIncidentId.value)
      if (matched) selectedIncident.value = matched
    }
    if (feedback.value?.key === 'feedbackSyncPaused') feedback.value = null
  } catch {
    feedback.value = { tone: 'warn', key: 'feedbackSyncPaused' }
  }
}

async function handleSimulate() {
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

async function handleBroadcast() {
  const res = await adapter.broadcastReload()
  feedback.value = res.ok
    ? { tone: 'ok', key: 'feedbackBroadcast', params: { etag: res.etag || status.value.bundleEtag } }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  await refresh()
}

async function handleIsolate(sid: string) {
  const res = await adapter.isolateSession(sid)
  feedback.value = res.ok
    ? { tone: 'ok', key: 'feedbackIsolated', params: { session: sid } }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  await refresh()
}

async function handleBatchIsolate(sids: string[]) {
  for (const sid of sids) {
    await adapter.isolateSession(sid)
  }
  feedback.value = { tone: 'ok', key: 'feedbackIsolated', params: { session: sids.join(', ') } }
  await refresh()
}

async function handleReload(path: string) {
  const res = await adapter.loadPolicy(path)
  feedback.value = res.ok
    ? { tone: 'ok', key: 'feedbackReloaded', params: { message: res.message || status.value.bundleVersion } }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  await refresh()
}

async function handleTogglePanic() {
  const next = !status.value.panicEnabled
  const res = await adapter.setPanic(next, 'block_all')
  feedback.value = res.ok
    ? { tone: next ? 'warn' : 'ok', key: next ? 'feedbackPanicOn' : 'feedbackPanicOff' }
    : { tone: 'error', key: 'feedbackFailed', params: { message: res.message } }
  await refresh()
}

async function handleExecutePlaybook(actions: string[], ev: SecurityEvent) {
  let done = 0
  if (actions.includes('isolate')) {
    await adapter.isolateSession(ev.sessionId)
    done += 1
  }
  if (actions.includes('sync')) {
    await adapter.broadcastReload()
    done += 1
  }
  if (actions.includes('export')) {
    window.open('/api/v1/report/markdown', '_blank', 'noopener')
    done += 1
  }
  if (actions.includes('panic')) {
    await adapter.setPanic(true, 'block_all')
    done += 1
  }
  feedback.value = { tone: 'ok', key: 'playbookExecuted', params: { count: done } }
  await refresh()
}

async function handleRapidRespondIncident(ev: SecurityEvent) {
  try {
    await adapter.executeRapidResponse({
      scenario_id: ev.mitreTechnique || 'incident-response',
      session_id: ev.sessionId,
      tool_name: ev.mcpTool || 'http_request',
      payload: `${ev.method} ${ev.path} ${ev.reason ?? ''}`,
      hitl_mode: 'smart',
      target_host: 'gateway-edge-01',
    })
  } catch {
    // navigate to harness runtime anyway so operator sees state
  }
  agentsInitialTab.value = 'harness'
  activeView.value = 'agents'
  syncUrl({ view: 'agents', agentTab: 'harness', incidentId: null })
  await refresh()
}

async function refreshModelLabel() {
  try {
    const pool = await adapter.getActiveModelPool()
    if (pool?.primary?.model_id) {
      activeModelLabel.value = pool.primary.model_id
    }
  } catch {
    // keep default offline label
  }
}

onMounted(() => {
  if (typeof window !== 'undefined' && window.location.pathname === '/') {
    syncUrl(currentRoute('overview'), true)
  }
  checkAuthStatus()
  refresh()
  refreshModelLabel()
  window.addEventListener('keydown', onGlobalKeydown)
  window.addEventListener('popstate', onPopState)
  timer = window.setInterval(refresh, 3000)
})

onUnmounted(() => {
  window.removeEventListener('keydown', onGlobalKeydown)
  window.removeEventListener('popstate', onPopState)
  if (timer) window.clearInterval(timer)
})
</script>

<template>
  <el-config-provider :locale="elLocale">
    <AppShell v-model:mobile-nav-open="mobileNavOpen">
      <template #topbar>
        <TopNavBar
          :active-view="activeView"
          :simulating="simulating"
          @select="selectView"
          @simulate="handleSimulate"
          @open-search="searchOpen = true"
          @open-mobile-nav="mobileNavOpen = true"
        />
      </template>

      <template #sidebar>
        <SidebarNav
          :active-view="activeView"
          :status="status"
          :mode-label="modeLabel"
          :transport-label="transportLabel"
          :event-count="events.length"
          :high-risk-count="highRiskCount"
          :host-risk-count="hostRiskCount"
          :collapsed="sidebarCollapsed"
          @select="selectView"
          @toggle-collapse="toggleSidebarCollapse"
        />
      </template>

      <template #mobile-sidebar>
        <SidebarNav
          :active-view="activeView"
          :status="status"
          :mode-label="modeLabel"
          :transport-label="transportLabel"
          :event-count="events.length"
          :high-risk-count="highRiskCount"
          :host-risk-count="hostRiskCount"
          in-drawer
          @select="selectView"
        />
      </template>

      <FeedbackBanner
        v-if="feedback"
        :tone="feedback.tone"
        :message="feedbackText"
        @close="feedback = null"
      />

      <OverviewView
        v-if="activeView === 'overview'"
        :status="status"
        :events="events"
        :intel="intel"
        :active-model-label="activeModelLabel"
        @investigate="openIncident"
        @navigate="selectView"
        @switch-model="openModelsStudio"
      />
      <HostMonitorView
        v-else-if="activeView === 'host'"
        :adapter="adapter"
        :hosts="hostTelemetry"
        @refresh="refresh"
      />
      <EventsView
        v-else-if="activeView === 'events'"
        :events="events"
        @investigate="openIncident"
        @isolate="handleIsolate"
        @batch-isolate="handleBatchIsolate"
      />
      <IncidentDetailView
        v-else-if="activeView === 'incident'"
        :events="events"
        :selected-event="selectedIncident"
        @back="selectView('events')"
        @simulate="handleSimulate"
        @execute-playbook="handleExecutePlaybook"
        @rapid-respond="handleRapidRespondIncident"
      />
      <AgentStudioView
        v-else-if="activeView === 'agents'"
        :adapter="adapter"
        :initial-tab="agentsInitialTab"
        @tab-change="handleAgentTabChange"
      />
      <PolicyView
        v-else
        :adapter="adapter"
        :status="status"
        :bundle-history="bundleHistory"
        :agents="agents"
        @reload="handleReload"
        @broadcast="handleBroadcast"
        @isolate="handleIsolate"
        @toggle-panic="handleTogglePanic"
        @refresh-fleet="refresh"
      />
    </AppShell>

    <GlobalSearchDialog
      v-model="searchOpen"
      :events="events"
      @navigate="selectView"
      @investigate="openIncident"
      @simulate="handleSimulate"
      @toggle-theme="toggleTheme"
    />
    <AdminAuthDialog @unlocked="refresh" />
  </el-config-provider>
</template>
