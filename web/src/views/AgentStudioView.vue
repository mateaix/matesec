<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import ExpertsPanel from '../components/agents/ExpertsPanel.vue'
import ModelsPanel from '../components/agents/ModelsPanel.vue'
import HarnessPanel from '../components/agents/HarnessPanel.vue'
import HarnessRuntimePanel from '../components/agents/HarnessRuntimePanel.vue'
import KillChainPanel from '../components/agents/KillChainPanel.vue'
import McpSlmPanel from '../components/agents/McpSlmPanel.vue'
import VendorConnectorsPanel from '../components/agents/VendorConnectorsPanel.vue'
import { useI18n } from '../i18n'
import { pickRecommendedModels, type ProviderSaveOptions } from '../utils/providerScenario'
import type { StudioTab } from '../composables/useConsoleRoute'
import type {
  ActionCheckpointItem,
  ActiveModelPoolItem,
  HarnessConfigItem,
  HarnessDryRunInput,
  HarnessRunItem,
  HarnessTraceItem,
  KillChainSessionItem,
  KillChainSummaryItem,
  ManagerStatusItem,
  McpGuardLogItem,
  McpInspectInput,
  McpServerItem,
  ModelProviderItem,
  PatrolJobItem,
  PendingApprovalItem,
  ProviderPresetItem,
  RapidRespondInput,
  RuntimeEventItem,
  RuntimeHealthItem,
  RuntimeSummaryItem,
  SecurityExpertItem,
  SecuritySlmItem,
  SecurityTeamItem,
  SecurityVendorTemplateItem,
  SlmActiveConfigItem,
  TeamRunResult,
  TransportAdapter,
  VendorConnectorItem,
} from '../transport/adapter'

const props = defineProps<{
  adapter: TransportAdapter
  initialTab?: StudioTab
}>()

const emit = defineEmits<{
  tabChange: [tab: StudioTab]
}>()

const { t } = useI18n()

const activeTab = ref<StudioTab>(props.initialTab ?? 'harness')

watch(
  () => props.initialTab,
  (next) => {
    if (next && next !== activeTab.value) activeTab.value = next
  },
)

watch(activeTab, (tab) => {
  emit('tabChange', tab)
})
const slms = ref<SecuritySlmItem[]>([])
const activeSlm = ref<SlmActiveConfigItem>({
  active_model_id: 'qwen3guard-stream-0.6b',
  endpoint_override: 'http://127.0.0.1:11434',
  timeout_ms: 300,
  fallback_enabled: true,
})
const mcpServers = ref<McpServerItem[]>([])
const mcpLogs = ref<McpGuardLogItem[]>([])
const lastMcpResult = ref<McpGuardLogItem | null>(null)
const vendorCatalog = ref<SecurityVendorTemplateItem[]>([])
const vendorConnectors = ref<VendorConnectorItem[]>([])
const experts = ref<SecurityExpertItem[]>([])
const teams = ref<SecurityTeamItem[]>([])
const lastTeamRun = ref<TeamRunResult | null>(null)
const presets = ref<ProviderPresetItem[]>([])
const providers = ref<ModelProviderItem[]>([])
const pool = ref<ActiveModelPoolItem>({
  primary: { provider_id: 'offline-heuristic', model_id: 'matesec-l3-guard' },
  fast: { provider_id: 'offline-heuristic', model_id: 'matesec-l3-guard' },
  fallback_chain: [],
})

const harnessConfig = ref<HarnessConfigItem>({
  runtime_limits: {
    max_iters: 32,
    max_input_tokens: 128000,
    temperature: 0.2,
    top_p: 0.9,
    max_tokens: 4096,
    tool_call_limit_enabled: true,
    tool_call_run_limit: 40,
    turn_resume_max_attempts: 2,
    model_retry: { enabled: true, max_retries: 2, initial_delay_ms: 1000, max_delay_ms: 60000 },
    tool_retry: { enabled: true, max_retries: 5, initial_delay_ms: 1000, max_delay_ms: 60000 },
  },
  compaction: {
    enabled: true,
    threshold_ratio: 0.78,
    keep_recent_turns: 6,
    auto_summarize: true,
  },
  hitl_mode: 'smart',
  sandbox_mode: 'workspace-write',
  checkpoint_enabled: true,
  telemetry_enabled: true,
  tool_guard_rules: [],
})
const harnessTraces = ref<HarnessTraceItem[]>([])
const lastTrace = ref<HarnessTraceItem | null>(null)
const runtimeSummary = ref<RuntimeSummaryItem>({
  total_runs: 0,
  avg_reflex_us: 0,
  contained_count: 0,
  pending_approvals: 0,
  active_checkpoints: 0,
  reverted_checkpoints: 0,
  open_circuits: 0,
  active_route: 'offline-heuristic/matesec-l3-guard',
  failover_active: false,
  circuits: [],
})
const runtimeHealth = ref<RuntimeHealthItem>({
  p50_us: 0,
  p95_us: 0,
  p99_us: 0,
  max_us: 0,
  total_samples: 0,
  goroutines: 0,
  heap_alloc_mb: 0,
  num_gc: 0,
  panic_recoveries: 0,
  burst_shed_count: 0,
  storage: {
    db_bytes: 0,
    wal_bytes: 0,
    ocsf_count: 0,
    runs_count: 0,
    checkpoints_count: 0,
    killchain_count: 0,
    mcp_logs_count: 0,
  },
})
const runtimeRuns = ref<HarnessRunItem[]>([])
const lastRuntimeRun = ref<HarnessRunItem | null>(null)
const runtimeCheckpoints = ref<ActionCheckpointItem[]>([])
const runtimeApprovals = ref<PendingApprovalItem[]>([])
const managerStatus = ref<ManagerStatusItem>({
  state: 'stopped',
  uptime_sec: 0,
  worker_count: 4,
  active_count: 0,
  queue_depth: 0,
  total_dispatched: 0,
  total_completed: 0,
  total_cancelled: 0,
  sse_subscribers: 0,
  active_handles: [],
  recent_events: [],
})
const patrolJobs = ref<PatrolJobItem[]>([])
const sseConnected = ref(false)
const liveEvents = ref<RuntimeEventItem[]>([])
let unsubEvents: (() => void) | null = null
let uptimeTimer: ReturnType<typeof setInterval> | null = null
let sseRefreshTimer: ReturnType<typeof setTimeout> | null = null

function scheduleRuntimeRefresh() {
  if (sseRefreshTimer) return
  sseRefreshTimer = setTimeout(() => {
    sseRefreshTimer = null
    loadRuntime()
  }, 300)
}
const killChainSummary = ref<KillChainSummaryItem>({
  tracked_sessions: 0,
  active_killchains: 0,
  autonomous_agents: 0,
  isolated_sessions: 0,
})
const killChainSessions = ref<KillChainSessionItem[]>([])
const selectedKillChainSession = ref<KillChainSessionItem | null>(null)

async function loadKillChain() {
  const [sum, list] = await Promise.all([
    props.adapter.getKillChainSummary().catch(() => killChainSummary.value),
    props.adapter.listKillChainSessions(30).catch(() => killChainSessions.value),
  ])
  killChainSummary.value = sum
  killChainSessions.value = list
  if (selectedKillChainSession.value) {
    const refreshed = list.find((s) => s.session_id === selectedKillChainSession.value?.session_id)
    selectedKillChainSession.value = refreshed ?? list[0] ?? null
  } else if (list.length) {
    selectedKillChainSession.value = list[0]
  }
}

async function loadRuntime() {
  const [sum, runs, cps, apprs, mgr, pats, hlth] = await Promise.all([
    props.adapter.getHarnessRuntimeSummary().catch(() => runtimeSummary.value),
    props.adapter.listHarnessRuns(12).catch(() => runtimeRuns.value),
    props.adapter.listHarnessCheckpoints(20).catch(() => runtimeCheckpoints.value),
    props.adapter.listHarnessApprovals('all').catch(() => runtimeApprovals.value),
    props.adapter.getHarnessManagerStatus().catch(() => managerStatus.value),
    props.adapter.listPatrolJobs().catch(() => patrolJobs.value),
    props.adapter.getHarnessHealth().catch(() => runtimeHealth.value),
  ])
  runtimeSummary.value = sum
  runtimeRuns.value = runs
  runtimeCheckpoints.value = cps
  runtimeApprovals.value = apprs
  managerStatus.value = mgr
  patrolJobs.value = pats
  runtimeHealth.value = hlth
  if (!liveEvents.value.length && mgr.recent_events?.length) {
    liveEvents.value = mgr.recent_events.slice(0, 40)
  }
  if (!lastRuntimeRun.value && runs.length) lastRuntimeRun.value = runs[0]
}

async function handlePauseManager() {
  try {
    managerStatus.value = await props.adapter.pauseHarnessManager()
    ElMessage.warning(t('mgrPausedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleResumeManager() {
  try {
    managerStatus.value = await props.adapter.resumeHarnessManager()
    ElMessage.success(t('mgrResumedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleScaleWorkers(count: number) {
  try {
    const res = await props.adapter.scaleHarnessWorkers(count)
    managerStatus.value = res.snapshot
    ElMessage.success(t('mgrScaledMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleCancelRun(runId: string) {
  try {
    const res = await props.adapter.cancelHarnessRun(runId)
    lastRuntimeRun.value = res.run
    ElMessage.warning(t('mgrCancelledMsg'))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleTogglePatrol(id: string, enabled: boolean) {
  try {
    await props.adapter.updatePatrolJob(id, { enabled })
    patrolJobs.value = await props.adapter.listPatrolJobs()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleChangePatrolInterval(id: string, intervalSec: number) {
  try {
    await props.adapter.updatePatrolJob(id, { interval_sec: intervalSec })
    patrolJobs.value = await props.adapter.listPatrolJobs()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleRunPatrolNow(id: string) {
  try {
    await props.adapter.triggerPatrolJob(id)
    ElMessage.success(t('mgrPatrolRanMsg'))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSlimStorage() {
  try {
    await props.adapter.triggerStorageSlim()
    ElMessage.success(t('mgrSlimOkMsg'))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function loadAll() {
  const [ex, tm, pr, pv, pl, hc, tr, sc, sa, ms, ml, vc, vcn] = await Promise.all([
    props.adapter.listExperts().catch(() => experts.value),
    props.adapter.listTeams().catch(() => teams.value),
    props.adapter.listProviderPresets().catch(() => presets.value),
    props.adapter.listModelProviders().catch(() => providers.value),
    props.adapter.getActiveModelPool().catch(() => pool.value),
    props.adapter.getHarnessConfig().catch(() => harnessConfig.value),
    props.adapter.listHarnessTraces(12).catch(() => harnessTraces.value),
    props.adapter.listSecuritySlms().catch(() => slms.value),
    props.adapter.getActiveSlm().catch(() => activeSlm.value),
    props.adapter.listMcpServers().catch(() => mcpServers.value),
    props.adapter.listMcpGuardLogs(15).catch(() => mcpLogs.value),
    props.adapter.listVendorCatalog().catch(() => vendorCatalog.value),
    props.adapter.listVendorConnectors().catch(() => vendorConnectors.value),
  ])
  experts.value = ex
  teams.value = tm
  presets.value = pr
  providers.value = pv
  pool.value = pl
  harnessConfig.value = hc
  harnessTraces.value = tr
  slms.value = sc
  activeSlm.value = sa
  mcpServers.value = ms
  mcpLogs.value = ml
  vendorCatalog.value = vc
  vendorConnectors.value = vcn
  if (!lastTrace.value && tr.length) {
    lastTrace.value = tr[0]
  }
  if (!lastMcpResult.value && ml.length) {
    lastMcpResult.value = ml[0]
  }
  await Promise.all([loadRuntime(), loadKillChain()])
}

async function handleSimulateKillChain(scenario: 'slow-exfil' | 'priv-esc' | 'swarm-probe' | 'benign-human') {
  try {
    const res = await props.adapter.simulateKillChain(scenario)
    selectedKillChainSession.value = res.session
    ElMessage.success(t('kcSimulatedMsg'))
    await Promise.all([loadKillChain(), loadRuntime()])
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleIsolateKillChain(sessionId: string) {
  try {
    const res = await props.adapter.isolateKillChainSession(sessionId)
    selectedKillChainSession.value = res.session
    ElMessage.warning(t('kcIsolatedMsg'))
    await Promise.all([loadKillChain(), loadRuntime()])
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleResetKillChain(sessionId: string) {
  try {
    await props.adapter.resetKillChainSession(sessionId)
    if (selectedKillChainSession.value?.session_id === sessionId) {
      selectedKillChainSession.value = null
    }
    ElMessage.success(t('kcResetMsg'))
    await loadKillChain()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

function runStatusLabel(status: string): string {
  switch (status) {
    case 'awaiting_approval':
      return t('statusAwaitingApproval')
    case 'completed':
      return t('statusCompleted')
    case 'cancelled':
      return t('statusCancelled')
    case 'contained':
      return t('statusContained')
    case 'allowed':
      return t('statusAllowed')
    default:
      return status
  }
}

async function handleRapidRespond(input: RapidRespondInput) {
  try {
    const run = await props.adapter.executeRapidResponse(input)
    lastRuntimeRun.value = run
    ElMessage.success(t('runtimeExecutedMsg', { status: runStatusLabel(run.status), us: run.total_duration_us }))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleResolveApproval(id: string, decision: 'approve' | 'reject') {
  try {
    const res = await props.adapter.resolveHarnessApproval(id, decision, 'soc-operator')
    if ((res as any)?.run) {
      lastRuntimeRun.value = (res as any).run
    }
    ElMessage.success(decision === 'approve' ? t('runtimeApprovedMsg') : t('runtimeRejectedMsg'))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleRollbackCheckpoint(id: string) {
  try {
    await props.adapter.rollbackHarnessCheckpoint(id)
    ElMessage.success(t('runtimeRolledBackMsg'))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleTripCircuit() {
  try {
    const res = await props.adapter.tripFailoverCircuit(undefined, 401, 'Simulated 401 unauthorized')
    ElMessage.warning(t('runtimeCircuitTrippedMsg', { route: res.active_route }))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleResetCircuit() {
  try {
    const res = await props.adapter.resetFailoverCircuit()
    ElMessage.success(t('runtimeCircuitResetMsg', { route: res.active_route }))
    await loadRuntime()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSetActiveSlm(modelId: string) {
  try {
    activeSlm.value = await props.adapter.saveActiveSlm({
      ...activeSlm.value,
      active_model_id: modelId,
    })
    ElMessage.success(t('slmActivatedMsg', { model: modelId }))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSaveMcpServer(srv: McpServerItem, isNew: boolean) {
  try {
    await props.adapter.saveMcpServer(srv, isNew)
    ElMessage.success(t('mcpServerSavedMsg'))
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDeleteMcpServer(id: string) {
  const res = await props.adapter.deleteMcpServer(id)
  if (res.ok) {
    ElMessage.success(t('mcpServerDeletedMsg'))
    await loadAll()
  } else {
    ElMessage.error(res.message || t('notAvailable'))
  }
}

async function handleProbeMcpServer(id: string) {
  try {
    const res = await props.adapter.probeMcpServer(id)
    if (res.ok) ElMessage.success(`${id}: ${res.status} (${res.latency_ms}ms)`)
    else ElMessage.warning(`${id}: ${res.message}`)
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleInspectMcp(input: McpInspectInput) {
  try {
    lastMcpResult.value = await props.adapter.inspectMcpRealtime(input)
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSaveVendor(conn: VendorConnectorItem, isNew: boolean) {
  try {
    await props.adapter.saveVendorConnector(conn, isNew)
    ElMessage.success(t('vendorsSavedMsg'))
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDeleteVendor(id: string) {
  const res = await props.adapter.deleteVendorConnector(id)
  if (res.ok) {
    ElMessage.success(t('vendorsDeletedMsg'))
    await loadAll()
  } else {
    ElMessage.error(res.message || t('notAvailable'))
  }
}

async function handleProbeVendor(id: string) {
  try {
    const res = await props.adapter.probeVendorConnector(id)
    if (res.ok) ElMessage.success(`${id}: ${res.status} (${res.latency_ms}ms)`)
    else ElMessage.warning(`${id}: ${res.message}`)
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDispatchVendor(id: string) {
  try {
    const res = await props.adapter.dispatchVendorTest(id)
    ElMessage.success(t('vendorsDispatchOkMsg', { format: res.format.toUpperCase(), count: res.dispatched_count }))
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSaveExpert(exp: SecurityExpertItem, isNew: boolean) {
  try {
    await props.adapter.saveExpert(exp, isNew)
    ElMessage.success(t('expertsSavedMsg'))
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleCloneExpert(exp: SecurityExpertItem) {
  try {
    await props.adapter.cloneExpert(exp.id, `${exp.id}-copy-${Date.now() % 1000}`, `${exp.name} (Copy)`)
    ElMessage.success(t('expertsClonedMsg'))
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleToggleExpert(exp: SecurityExpertItem, enabled: boolean) {
  try {
    await props.adapter.toggleExpert(exp.id, enabled)
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDeleteExpert(id: string) {
  const res = await props.adapter.deleteExpert(id)
  if (res.ok) {
    ElMessage.success(t('expertsDeletedMsg'))
    await loadAll()
  } else {
    ElMessage.error(res.message || t('notAvailable'))
  }
}

async function handleSaveTeam(tm: SecurityTeamItem, isNew: boolean) {
  try {
    await props.adapter.saveTeam(tm, isNew)
    ElMessage.success(t('teamsSavedMsg'))
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDeleteTeam(id: string) {
  const res = await props.adapter.deleteTeam(id)
  if (res.ok) await loadAll()
  else ElMessage.error(res.message || t('notAvailable'))
}

async function handleRunTeam(id: string) {
  try {
    lastTeamRun.value = await props.adapter.runTeam(id)
    ElMessage.success(t('teamsRunOkMsg', { summary: lastTeamRun.value.threat_level }))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSaveProvider(p: ModelProviderItem, isNew: boolean, options?: ProviderSaveOptions) {
  try {
    const saved = await props.adapter.saveModelProvider(p, isNew)
    if (options && (options.autoSetPrimary || options.autoSetFast) && saved.models.length) {
      const rec = pickRecommendedModels(saved.models)
      const nextPool: ActiveModelPoolItem = {
        primary: options.autoSetPrimary && rec.primary
          ? { provider_id: saved.id, model_id: rec.primary.id }
          : pool.value.primary,
        fast: options.autoSetFast && rec.fast
          ? { provider_id: saved.id, model_id: rec.fast.id }
          : pool.value.fast,
        embedding: rec.embedding && !pool.value.embedding
          ? { provider_id: saved.id, model_id: rec.embedding.id }
          : pool.value.embedding,
        fallback_chain: [...(pool.value.fallback_chain ?? [])],
      }
      if (
        options.keepOfflineFallback &&
        !nextPool.fallback_chain.some((r) => r.provider_id === 'offline-heuristic')
      ) {
        nextPool.fallback_chain.push({ provider_id: 'offline-heuristic', model_id: 'matesec-l3-guard' })
      }
      pool.value = await props.adapter.saveActiveModelPool(nextPool)
    }
    if (options?.probeAfterSave) {
      const probe = await props.adapter.probeModelProvider(saved.id)
      if (probe.ok) ElMessage.success(`${saved.name}: ${probe.status} (${probe.latency_ms}ms)`)
      else ElMessage.warning(`${saved.name}: ${probe.message}`)
    } else {
      ElMessage.success(t('providerSavedMsg'))
    }
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDeleteProvider(id: string) {
  const res = await props.adapter.deleteModelProvider(id)
  if (res.ok) {
    ElMessage.success(t('providerDeletedMsg'))
    await loadAll()
  } else {
    ElMessage.error(res.message || t('notAvailable'))
  }
}

async function handleProbeProvider(id: string) {
  try {
    const res = await props.adapter.probeModelProvider(id)
    if (res.ok) ElMessage.success(`${id}: ${res.status} (${res.latency_ms}ms)`)
    else ElMessage.warning(`${id}: ${res.message}`)
    await loadAll()
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleFetchModels(id: string) {
  try {
    const res = await props.adapter.fetchProviderModels(id)
    if (res.ok) {
      ElMessage.success(t('providerFetchSuccessMsg', { count: res.fetched }))
      await loadAll()
    } else {
      ElMessage.warning(t('providerFetchFailMsg', { reason: res.message }))
    }
  } catch (err: any) {
    ElMessage.error(t('providerFetchFailMsg', { reason: String(err?.message ?? err) }))
  }
}

async function handleSavePool(nextPool: ActiveModelPoolItem) {
  try {
    pool.value = await props.adapter.saveActiveModelPool(nextPool)
    ElMessage.success(t('poolSavedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleSaveHarness(cfg: HarnessConfigItem) {
  try {
    harnessConfig.value = await props.adapter.saveHarnessConfig(cfg)
    ElMessage.success(t('harnessSavedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleResetGuards() {
  try {
    harnessConfig.value = await props.adapter.resetToolGuardRules()
    ElMessage.success(t('harnessSavedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function handleDryRun(input: HarnessDryRunInput) {
  try {
    const tr = await props.adapter.runHarnessDryRun(input)
    lastTrace.value = tr
    harnessTraces.value = await props.adapter.listHarnessTraces(12)
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

onMounted(() => {
  loadAll()
  unsubEvents = props.adapter.subscribeHarnessEvents(
    (ev) => {
      liveEvents.value = [ev, ...liveEvents.value.filter((x) => x.event_id !== ev.event_id)].slice(0, 40)
      if (
        ev.type === 'state_changed' ||
        ev.type === 'run_completed' ||
        ev.type === 'run_cancelled' ||
        ev.type === 'run_resumed' ||
        ev.type === 'approval_resolved' ||
        ev.type === 'checkpoint_reverted' ||
        ev.type === 'circuit_changed' ||
        ev.type === 'patrol_tick' ||
        ev.type === 'burst_shed' ||
        ev.type === 'worker_panic_recovered'
      ) {
        scheduleRuntimeRefresh()
      }
    },
    (snap) => {
      managerStatus.value = snap
      if (snap.recent_events?.length) {
        liveEvents.value = snap.recent_events.slice(0, 40)
      }
    },
    (connected) => {
      sseConnected.value = connected
    },
  )
  uptimeTimer = setInterval(() => {
    if (managerStatus.value.state === 'running' || managerStatus.value.state === 'paused') {
      managerStatus.value.uptime_sec = (managerStatus.value.uptime_sec || 0) + 1
    }
  }, 1000)
})

onBeforeUnmount(() => {
  unsubEvents?.()
  if (uptimeTimer) clearInterval(uptimeTimer)
  if (sseRefreshTimer) clearTimeout(sseRefreshTimer)
})
</script>

<template>
  <div class="space-y-4">
    <div class="flex items-center justify-between gap-3">
      <h1 class="text-[18px] font-semibold tracking-tight" style="color: var(--text-primary)">
        {{ t('agentsViewTitle') }}
      </h1>
    </div>

    <el-tabs v-model="activeTab">
      <el-tab-pane :label="t('tabAgentHarness')" name="harness">
        <HarnessRuntimePanel
          :summary="runtimeSummary"
          :health="runtimeHealth"
          :manager-status="managerStatus"
          :sse-connected="sseConnected"
          :live-events="liveEvents"
          :patrols="patrolJobs"
          :runs="runtimeRuns"
          :last-run="lastRuntimeRun"
          :checkpoints="runtimeCheckpoints"
          :approvals="runtimeApprovals"
          @respond="handleRapidRespond"
          @resolve-approval="handleResolveApproval"
          @cancel-run="handleCancelRun"
          @rollback="handleRollbackCheckpoint"
          @trip-circuit="handleTripCircuit"
          @reset-circuit="handleResetCircuit"
          @pause-manager="handlePauseManager"
          @resume-manager="handleResumeManager"
          @scale-workers="handleScaleWorkers"
          @toggle-patrol="handleTogglePatrol"
          @change-patrol-interval="handleChangePatrolInterval"
          @run-patrol-now="handleRunPatrolNow"
          @slim-storage="handleSlimStorage"
        >
          <template #guard-config>
            <HarnessPanel
              :config="harnessConfig"
              :traces="harnessTraces"
              :last-trace="lastTrace"
              @save="handleSaveHarness"
              @reset-guards="handleResetGuards"
              @dry-run="handleDryRun"
            />
          </template>
        </HarnessRuntimePanel>
      </el-tab-pane>

      <el-tab-pane :label="t('tabKillChain')" name="killchain">
        <KillChainPanel
          :summary="killChainSummary"
          :sessions="killChainSessions"
          :selected-session="selectedKillChainSession"
          @simulate="handleSimulateKillChain"
          @select="(s) => (selectedKillChainSession = s)"
          @isolate="handleIsolateKillChain"
          @reset="handleResetKillChain"
        />
      </el-tab-pane>

      <el-tab-pane :label="t('tabMcpSlm')" name="mcp-slm">
        <McpSlmPanel
          :slms="slms"
          :active-slm="activeSlm"
          :servers="mcpServers"
          :logs="mcpLogs"
          :last-result="lastMcpResult"
          @set-active-slm="handleSetActiveSlm"
          @save-server="handleSaveMcpServer"
          @delete-server="handleDeleteMcpServer"
          @probe-server="handleProbeMcpServer"
          @inspect="handleInspectMcp"
        />
      </el-tab-pane>

      <el-tab-pane :label="t('tabVendorEcosystem')" name="vendors">
        <VendorConnectorsPanel
          :catalog="vendorCatalog"
          :connectors="vendorConnectors"
          @save="handleSaveVendor"
          @delete="handleDeleteVendor"
          @probe="handleProbeVendor"
          @dispatch-test="handleDispatchVendor"
        />
      </el-tab-pane>

      <el-tab-pane :label="t('tabExpertsTeams')" name="experts">
        <ExpertsPanel
          :experts="experts"
          :teams="teams"
          :providers="providers"
          :last-team-run="lastTeamRun"
          @save-expert="handleSaveExpert"
          @clone-expert="handleCloneExpert"
          @toggle-expert="handleToggleExpert"
          @delete-expert="handleDeleteExpert"
          @save-team="handleSaveTeam"
          @delete-team="handleDeleteTeam"
          @run-team="handleRunTeam"
        />
      </el-tab-pane>

      <el-tab-pane :label="t('tabModelsProviders')" name="models">
        <ModelsPanel
          :presets="presets"
          :providers="providers"
          :pool="pool"
          @save-provider="handleSaveProvider"
          @delete-provider="handleDeleteProvider"
          @probe-provider="handleProbeProvider"
          @fetch-models="handleFetchModels"
          @save-pool="handleSavePool"
        />
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
