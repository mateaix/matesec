import type { Messages } from '../i18n/types'
import type { PatrolJobItem, RuntimeEventItem } from '../transport/adapter'

type TranslateFn = (key: keyof Messages, params?: Record<string, string | number>) => string

const EVENT_TYPE_KEYS: Record<string, keyof Messages> = {
  state_changed: 'evTypeStateChanged',
  burst_shed: 'evTypeBurstShed',
  run_queued: 'evTypeRunQueued',
  worker_panic_recovered: 'evTypeWorkerPanic',
  checkpoint_created: 'evTypeCheckpointCreated',
  approval_waiting: 'evTypeApprovalWaiting',
  run_completed: 'evTypeRunCompleted',
  run_cancelled: 'evTypeRunCancelled',
  approval_resolved: 'evTypeApprovalResolved',
  run_resumed: 'evTypeRunResumed',
  checkpoint_reverted: 'evTypeCheckpointReverted',
  circuit_changed: 'evTypeCircuitChanged',
  patrol_tick: 'evTypePatrolTick',
}

const PATROL_NAME_KEYS: Record<string, keyof Messages> = {
  'patrol-circuit-recovery': 'patrolNameCircuit',
  'patrol-killchain-sweep': 'patrolNameKillchain',
  'patrol-stale-approvals': 'patrolNameApprovals',
  'patrol-agent-heartbeat': 'patrolNameHeartbeat',
  'patrol-storage-slim': 'patrolNameStorageSlim',
}

const ZH_PATROL_TITLE_MAP: Record<string, keyof Messages> = {
  '模型熔断自愈巡检': 'patrolNameCircuit',
  '跨工具杀伤链扫描': 'patrolNameKillchain',
  '待审批队列超时巡检': 'patrolNameApprovals',
  '边缘节点心跳体检': 'patrolNameHeartbeat',
  '存储 WAL 瘦身与留存清理': 'patrolNameStorageSlim',
}

function localizedStatus(t: TranslateFn, status: string): string {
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
    case 'pending':
      return t('statusPending')
    case 'approved':
      return t('statusApproved')
    case 'rejected':
      return t('statusRejected')
    default:
      return status
  }
}

export function formatEventType(t: TranslateFn, type: string): string {
  const key = EVENT_TYPE_KEYS[type]
  return key ? t(key) : type
}

export function formatPatrolName(t: TranslateFn, job: Pick<PatrolJobItem, 'id' | 'name'>): string {
  const key = PATROL_NAME_KEYS[job.id]
  return key ? t(key) : job.name
}

export function formatEventTitle(t: TranslateFn, ev: RuntimeEventItem): string {
  const raw = ev.title || ''
  // Map patrol_tick titles via data.job_id first, then fallback to known built-in Chinese names.
  const jobId = typeof ev.data?.job_id === 'string' ? ev.data.job_id : ''
  if (ev.type === 'patrol_tick' && jobId && PATROL_NAME_KEYS[jobId]) {
    return t(PATROL_NAME_KEYS[jobId])
  }
  if (ZH_PATROL_TITLE_MAP[raw]) {
    return t(ZH_PATROL_TITLE_MAP[raw])
  }

  switch (raw) {
    case 'Runtime started':
      return t('evTitleRuntimeStarted')
    case 'Runtime paused':
      return t('evTitleRuntimePaused')
    case 'Runtime resumed':
      return t('evTitleRuntimeResumed')
    case 'Worker pool scaled':
      return t('evTitlePoolScaled')
    case 'Session burst shed':
      return t('evTitleBurstShed')
    case 'Worker panic recovered':
      return t('evTitleWorkerPanic')
    case 'Reversible checkpoint created':
      return t('evTitleCheckpointCreated')
    case 'Awaiting HITL approval':
      return t('evTitleApprovalWaiting')
    case 'Run cancelled':
      return t('evTitleRunCancelled')
    case 'Checkpoint rolled back':
      return t('evTitleCheckpointReverted')
    case 'Circuit restored':
      return t('evTitleCircuitRestored')
    case 'Storage slim completed':
      return t('evTitleStorageSlimDone')
  }

  let m: RegExpMatchArray | null
  if ((m = raw.match(/^Queued async (.+)$/))) {
    return t('evTitleQueuedAsync', { scenario: m[1] })
  }
  if ((m = raw.match(/^Queued (.+)$/))) {
    return t('evTitleQueued', { scenario: m[1] })
  }
  if ((m = raw.match(/^Run (\S+) \((.+)\)$/))) {
    return t('evTitleRunStatus', { status: localizedStatus(t, m[1]), scenario: m[2] })
  }
  if ((m = raw.match(/^Approval (\S+)$/))) {
    return t('evTitleApprovalStatus', { status: localizedStatus(t, m[1]) })
  }
  if ((m = raw.match(/^Run resumed -> (\S+)$/))) {
    return t('evTitleRunResumed', { status: localizedStatus(t, m[1]) })
  }
  if ((m = raw.match(/^Circuit opened \((.+)\)$/))) {
    return t('evTitleCircuitOpened', { provider: m[1] })
  }
  if ((m = raw.match(/^Auto-recovered (.+)$/))) {
    return t('evTitleAutoRecovered', { provider: m[1] })
  }

  return raw
}

export function formatPatrolSummary(t: TranslateFn, raw: string): string {
  if (!raw) return '—'

  switch (raw) {
    case 'Waiting for first sweep':
      return t('evDetailWaitingSweep')
    case 'All model provider circuits healthy':
      return t('evDetailAllCircuitsHealthy')
    case 'Patrol restored expired open circuit breaker':
      return t('evDetailPatrolRestoredCircuit')
  }

  let m: RegExpMatchArray | null
  if ((m = raw.match(/^Auto-recovered (\d+) expired circuit\(s\); (\d+) still cooling$/))) {
    return t('evDetailAutoRecoveredCircuits', { recovered: m[1], open: m[2] })
  }
  if ((m = raw.match(/^(\d+) circuit\(s\) currently open in cooldown$/))) {
    return t('evDetailCircuitsCooling', { count: m[1] })
  }
  if ((m = raw.match(/^(\d+) active kill-chain\(s\) across (\d+) session\(s\); (\d+) isolated$/))) {
    return t('evDetailKillchainWarn', { active: m[1], tracked: m[2], isolated: m[3] })
  }
  if ((m = raw.match(/^Scanned (\d+) session\(s\); (\d+) isolated$/))) {
    return t('evDetailKillchainScanned', { tracked: m[1], isolated: m[2] })
  }
  if ((m = raw.match(/^(\d+) pending approval\(s\) exceeding 5m SLA \((\d+) total\)$/))) {
    return t('evDetailApprovalsAging', { aging: m[1], total: m[2] })
  }
  if ((m = raw.match(/^(\d+) pending approval\(s\); all within SLA$/))) {
    return t('evDetailApprovalsOk', { count: m[1] })
  }
  if ((m = raw.match(/^(\d+)\/(\d+) edge agent\(s\) reporting fresh heartbeats$/))) {
    return t('evDetailHeartbeats', { fresh: m[1], total: m[2] })
  }
  if ((m = raw.match(/^Pruned (\d+) row\(s\); DB=(\d+)B WAL=(\d+)B$/))) {
    return t('evDetailStorageSlimDb', { pruned: m[1], db: m[2], wal: m[3] })
  }
  if ((m = raw.match(/^Pruned (\d+) row\(s\); WAL truncated \((\d+)B\)$/))) {
    return t('evDetailStorageSlimWal', { pruned: m[1], wal: m[2] })
  }

  return raw
}

export function formatEventDetail(t: TranslateFn, raw: string): string {
  if (!raw) return ''

  const patrol = formatPatrolSummary(t, raw)
  if (patrol !== raw) return patrol

  switch (raw) {
    case 'New run dispatching paused by operator':
      return t('evDetailPausedByOp')
    case 'Managed worker pool accepting runs again':
      return t('evDetailResumedPool')
  }

  let m: RegExpMatchArray | null
  if ((m = raw.match(/^Managed Harness Runtime booted with (\d+) worker\(s\)$/))) {
    return t('evDetailBooted', { count: m[1] })
  }
  if ((m = raw.match(/^Worker concurrency adjusted (\d+) -> (\d+)$/))) {
    return t('evDetailScaledWorkers', { prev: m[1], next: m[2] })
  }
  if ((m = raw.match(/^Active model route restored to (.+)$/))) {
    return t('evDetailRouteRestored', { route: m[1] })
  }
  if ((m = raw.match(/^Reverted (\S+) on (\S+) \((.+)\)$/))) {
    return t('evDetailRevertedCp', { action: m[1], target: m[2], id: m[3] })
  }
  if ((m = raw.match(/^fleet_panic_block paused for (\S+) \((.+)\)$/))) {
    return t('evDetailApprovalPaused', { session: m[1], id: m[2] })
  }
  if ((m = raw.match(/^risk=(\d+)\/100 latency=(\d+)µs route=(.+)$/))) {
    return t('evDetailRunMetrics', { risk: m[1], latency: m[2], route: m[3] })
  }
  if ((m = raw.match(/^Cancelled (\S+) on (\S+)$/))) {
    return t('evDetailCancelledOn', { scenario: m[1], session: m[2] })
  }
  if ((m = raw.match(/^Cancelled (\S+) \((.+)\)$/))) {
    return t('evDetailCancelledParen', { scenario: m[1], session: m[2] })
  }
  if ((m = raw.match(/^session=(\S+) exceeded (\d+) req\/s$/))) {
    return t('evDetailBurstExceeded', { session: m[1], limit: m[2] })
  }
  if ((m = raw.match(/^(\S+) (\S+) by (.+)$/))) {
    return t('evDetailApprovedBy', { action: m[1], status: localizedStatus(t, m[2]), actor: m[3] })
  }
  if ((m = raw.match(/^(\S+) on (\S+) \((.+)\)$/))) {
    return t('evDetailCheckpointOn', { action: m[1], session: m[2], id: m[3] })
  }

  return raw
}
