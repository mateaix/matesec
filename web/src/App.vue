<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import AppShell from './components/layout/AppShell.vue'
import TopHeader from './components/layout/TopHeader.vue'
import SidebarNav, { type ConsoleView } from './components/layout/sidebar/SidebarNav.vue'
import FeedbackBanner from './components/common/FeedbackBanner.vue'
import OverviewView from './views/OverviewView.vue'
import ForensicsView from './views/ForensicsView.vue'
import PolicyView from './views/PolicyView.vue'
import {
  createTransportAdapter,
  type AgentNodeItem,
  type BundleHistoryItem,
  type NodeStatus,
  type SecurityEvent,
  type ThreatIntelSummary,
} from './transport/adapter'
import { useI18n, type Messages } from './i18n'
import { ELEMENT_LOCALE_MAP } from './i18n/elementLocale'

const adapter = createTransportAdapter()
const { locale, t } = useI18n()

const elLocale = computed(() => ELEMENT_LOCALE_MAP[locale.value] ?? ELEMENT_LOCALE_MAP.en)
const activeView = ref<ConsoleView>('overview')
const simulating = ref(false)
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
const intel = ref<ThreatIntelSummary>({
  totalEventsAnalyzed: 0,
  honeyLootHits: 0,
  byMitreTechnique: {},
  byOwaspLlm: {},
  byAction: {},
})
const bundleHistory = ref<BundleHistoryItem[]>([])

let timer: number | undefined

const viewTitle = computed(() => {
  if (activeView.value === 'forensics') return t('viewForensicsTitle')
  if (activeView.value === 'policy') return t('viewPolicyTitle')
  return t('viewOverviewTitle')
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

onMounted(() => {
  refresh()
  timer = window.setInterval(refresh, 3000)
})

onUnmounted(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<template>
  <el-config-provider :locale="elLocale">
    <AppShell>
      <template #sidebar>
        <SidebarNav
          :active-view="activeView"
          :status="status"
          :mode-label="modeLabel"
          :transport-label="transportLabel"
          @select="activeView = $event"
        />
      </template>

      <template #header>
        <TopHeader
          :title="viewTitle"
          :simulating="simulating"
          @simulate="handleSimulate"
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
      />
      <ForensicsView
        v-else-if="activeView === 'forensics'"
        :events="events"
        @isolate="handleIsolate"
      />
      <PolicyView
        v-else
        :status="status"
        :bundle-history="bundleHistory"
        :agents="agents"
        @reload="handleReload"
        @broadcast="handleBroadcast"
        @isolate="handleIsolate"
        @toggle-panic="handleTogglePanic"
      />
    </AppShell>
  </el-config-provider>
</template>
