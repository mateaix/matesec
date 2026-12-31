/**
 * Unified TransportAdapter automatically switching between:
 * - Tauri v2 desktop IPC (when running inside the native shell)
 * - HTTPS/REST/WS (when served by the Go Hub control plane)
 */

export interface NodeStatus {
  mode: string
  bundleId: string
  bundleVersion: string
  bundleEtag: string
  verifyingKeyHex: string
  panicEnabled: boolean
  requestsTotal: number
  allowedTotal: number
  blockedTotal: number
  tarpittedTotal: number
  honeyLootHits: number
  dlpRedactionsTotal: number
  mcpPoisoningBlocked: number
  agentCount: number
  avgDecisionUs: number
  maxDecisionUs: number
  policyReloads: number
  transport: 'tauri-ipc' | 'http-ws'
}

export interface AgentNodeItem {
  agentId: string
  hostname: string
  os: string
  arch: string
  version: string
  activeBundleVersion: string
  activeBundleEtag: string
  defenseMode: string
  lastHeartbeatMs: number
}

export interface ThreatIntelSummary {
  totalEventsAnalyzed: number
  honeyLootHits: number
  byMitreTechnique: Record<string, number>
  byOwaspLlm: Record<string, number>
  byAction: Record<string, number>
}

export interface BundleHistoryItem {
  etag: string
  bundleId: string
  version: string
  sha256: string
  ruleCount: number
  createdAtMs: number
}

export interface SecurityEvent {
  id: string
  timeMs: number
  severityId: number
  action: string
  stage: string
  latencyUs: number
  method: string
  path: string
  mcpTool?: string
  sessionId: string
  sessionIsolated: boolean
  matchedRules: string[]
  honeyLoot: boolean
  mitreTactic?: string
  mitreTechnique?: string
  owaspLlm?: string
  reason?: string
}

export interface TransportAdapter {
  readonly kind: 'tauri-ipc' | 'http-ws'
  getStatus(): Promise<NodeStatus>
  listAgents(): Promise<AgentNodeItem[]>
  listEvents(limit?: number): Promise<SecurityEvent[]>
  getThreatIntel(): Promise<ThreatIntelSummary>
  listBundleHistory(limit?: number): Promise<BundleHistoryItem[]>
  loadPolicy(path: string): Promise<{ ok: boolean; message: string }>
  broadcastReload(): Promise<{ ok: boolean; etag?: string; message: string }>
  isolateSession(sessionId: string): Promise<{ ok: boolean; message: string }>
  simulateAttack(): Promise<{ ok: boolean; message: string }>
  setPanic(enabled: boolean, mode?: 'block_all' | 'passthrough'): Promise<{ ok: boolean; message: string }>
}

interface TauriWindow extends Window {
  __TAURI_INTERNALS__?: {
    invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>
  }
}

export class TauriIpcAdapter implements TransportAdapter {
  readonly kind = 'tauri-ipc' as const

  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    const win = window as TauriWindow
    if (!win.__TAURI_INTERNALS__?.invoke) {
      throw new Error('Tauri IPC runtime unavailable')
    }
    return (await win.__TAURI_INTERNALS__.invoke(cmd, args)) as T
  }

  async getStatus(): Promise<NodeStatus> {
    const raw = await this.invoke<Record<string, any>>('get_status')
    const data = raw?.data ?? {}
    const m = data.metrics ?? {}
    return {
      mode: data.defense_mode ?? 'active',
      bundleId: data.bundle_id ?? 'default',
      bundleVersion: data.bundle_version ?? '-',
      bundleEtag: data.bundle_etag ?? '-',
      verifyingKeyHex: data.verifying_key_hex ?? '',
      panicEnabled: Boolean(data.panic_enabled),
      requestsTotal: Number(m.requests_total ?? 0),
      allowedTotal: Number(m.allowed_total ?? 0),
      blockedTotal: Number(m.blocked_total ?? 0),
      tarpittedTotal: Number(m.tarpitted_total ?? 0),
      honeyLootHits: Number(m.honey_loot_hits ?? 0),
      dlpRedactionsTotal: Number(m.dlp_redactions_total ?? 0),
      mcpPoisoningBlocked: Number(m.mcp_poisoning_blocked ?? 0),
      agentCount: 1,
      avgDecisionUs: Number(m.avg_decision_us ?? 0),
      maxDecisionUs: Number(m.max_decision_us ?? 0),
      policyReloads: Number(m.policy_reloads ?? 0),
      transport: this.kind,
    }
  }

  async listAgents(): Promise<AgentNodeItem[]> {
    return []
  }

  async listEvents(limit = 80): Promise<SecurityEvent[]> {
    const raw = await this.invoke<Record<string, any>>('list_events', { limit })
    const items: any[] = raw?.data?.events ?? []
    return items.map(mapOcsfEvent)
  }

  async getThreatIntel(): Promise<ThreatIntelSummary> {
    return {
      totalEventsAnalyzed: 0,
      honeyLootHits: 0,
      byMitreTechnique: {},
      byOwaspLlm: {},
      byAction: {},
    }
  }

  async listBundleHistory(): Promise<BundleHistoryItem[]> {
    return []
  }

  async broadcastReload(): Promise<{ ok: boolean; etag?: string; message: string }> {
    return { ok: true, message: 'local' }
  }

  async isolateSession(sessionId: string): Promise<{ ok: boolean; message: string }> {
    return { ok: true, message: sessionId }
  }

  async simulateAttack(): Promise<{ ok: boolean; message: string }> {
    return { ok: false, message: 'hub-only' }
  }

  async loadPolicy(path: string): Promise<{ ok: boolean; message: string }> {
    const raw = await this.invoke<Record<string, any>>('load_policy', { path })
    return { ok: Boolean(raw?.ok), message: String(raw?.message ?? '') }
  }

  async setPanic(enabled: boolean, mode: 'block_all' | 'passthrough' = 'block_all') {
    const raw = await this.invoke<Record<string, any>>('set_panic', { enabled, mode })
    return { ok: Boolean(raw?.ok), message: String(raw?.message ?? '') }
  }
}

export class HttpWsAdapter implements TransportAdapter {
  readonly kind = 'http-ws' as const
  private readonly baseUrl: string

  constructor(baseUrl = '') {
    this.baseUrl = baseUrl
  }

  async getStatus(): Promise<NodeStatus> {
    const res = await fetch(`${this.baseUrl}/api/v1/status`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return {
      mode: data.defense_mode ?? 'hub-control',
      bundleId: data.active_bundle_id ?? 'default',
      bundleVersion: data.active_bundle_version ?? '-',
      bundleEtag: data.active_bundle_etag ?? '-',
      verifyingKeyHex: String(data.verifying_key_hex ?? ''),
      panicEnabled: Boolean(data.panic_enabled),
      requestsTotal: Number(data.metrics?.requests_total ?? 0),
      allowedTotal: Number(data.metrics?.allowed_total ?? 0),
      blockedTotal: Number(data.metrics?.blocked_total ?? 0),
      tarpittedTotal: Number(data.metrics?.tarpitted_total ?? 0),
      honeyLootHits: Number(data.metrics?.honey_loot_hits ?? 0),
      dlpRedactionsTotal: Number(data.metrics?.dlp_redactions_total ?? 0),
      mcpPoisoningBlocked: Number(data.metrics?.mcp_poisoning_blocked ?? 0),
      agentCount: Number(data.agent_count ?? 0),
      avgDecisionUs: Number(data.metrics?.avg_decision_us ?? 0),
      maxDecisionUs: Number(data.metrics?.max_decision_us ?? 0),
      policyReloads: Number(data.metrics?.policy_reloads ?? 0),
      transport: this.kind,
    }
  }

  async listAgents(): Promise<AgentNodeItem[]> {
    const res = await fetch(`${this.baseUrl}/api/v1/agents`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    const items: any[] = Array.isArray(data.agents) ? data.agents : []
    return items.map((a) => ({
      agentId: String(a.agent_id ?? ''),
      hostname: String(a.hostname ?? ''),
      os: String(a.os ?? ''),
      arch: String(a.arch ?? ''),
      version: String(a.version ?? ''),
      activeBundleVersion: String(a.active_bundle_version ?? ''),
      activeBundleEtag: String(a.active_bundle_etag ?? ''),
      defenseMode: String(a.defense_mode ?? 'active'),
      lastHeartbeatMs: Number(a.last_heartbeat_ms ?? 0),
    }))
  }

  async listEvents(limit = 80): Promise<SecurityEvent[]> {
    const res = await fetch(`${this.baseUrl}/api/v1/events?limit=${limit}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    const items: any[] = Array.isArray(data.events) ? data.events : []
    return items.map(mapOcsfEvent)
  }

  async getThreatIntel(): Promise<ThreatIntelSummary> {
    const res = await fetch(`${this.baseUrl}/api/v1/threat-intel`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return {
      totalEventsAnalyzed: Number(data.total_events_analyzed ?? 0),
      honeyLootHits: Number(data.honey_loot_hits ?? 0),
      byMitreTechnique: data.by_mitre_technique ?? {},
      byOwaspLlm: data.by_owasp_llm ?? {},
      byAction: data.by_action ?? {},
    }
  }

  async listBundleHistory(limit = 10): Promise<BundleHistoryItem[]> {
    const res = await fetch(`${this.baseUrl}/api/v1/bundles/history?limit=${limit}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    const items: any[] = Array.isArray(data.bundles) ? data.bundles : []
    return items.map((b) => ({
      etag: String(b.etag ?? ''),
      bundleId: String(b.bundle_id ?? ''),
      version: String(b.version ?? ''),
      sha256: String(b.sha256 ?? ''),
      ruleCount: Number(b.rule_count ?? 0),
      createdAtMs: Number(b.created_at_ms ?? 0),
    }))
  }

  async broadcastReload(): Promise<{ ok: boolean; etag?: string; message: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/control/broadcast-reload`, { method: 'POST' })
    const data = await res.json()
    return { ok: res.ok, etag: data.etag ? String(data.etag) : undefined, message: String(data.etag ?? '') }
  }

  async isolateSession(sessionId: string): Promise<{ ok: boolean; message: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/control/isolate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, agent_id: '*' }),
    })
    const data = await res.json()
    return { ok: res.ok, message: String(data.message ?? sessionId) }
  }

  async simulateAttack(): Promise<{ ok: boolean; message: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/demo/simulate`, { method: 'POST' })
    const data = await res.json()
    return { ok: res.ok, message: String(data.message ?? '') }
  }

  async loadPolicy(path: string): Promise<{ ok: boolean; message: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/bundles/compile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bundle_dir: path }),
    })
    const data = await res.json()
    return { ok: res.ok, message: String(data.error ?? data.etag ?? data.version ?? '') }
  }

  async setPanic(enabled: boolean, mode: 'block_all' | 'passthrough' = 'block_all') {
    const res = await fetch(`${this.baseUrl}/api/v1/control/panic`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled, mode }),
    })
    const data = await res.json()
    return { ok: res.ok, message: String(data.message ?? '') }
  }
}

function mapOcsfEvent(ev: any): SecurityEvent {
  const ext = ev?.matesec_ext ?? {}
  return {
    id: String(ev?.finding_info?.uid ?? ev?.id ?? Math.random().toString(36).slice(2)),
    timeMs: Number(ev?.time_ms ?? ev?.time ?? Date.now()),
    severityId: Number(ev?.severity_id ?? 1),
    action: String(ext.action ?? 'allow'),
    stage: String(ext.engine_stage ?? 'l0_fast'),
    latencyUs: Number(ext.decision_latency_us ?? 0),
    method: String(ext.request_method ?? 'GET'),
    path: String(ext.request_path ?? '/'),
    mcpTool: ext.mcp_tool || undefined,
    sessionId: String(ev?.actor?.session_uid ?? '-'),
    sessionIsolated: Boolean(ext.session_isolated),
    matchedRules: Array.isArray(ext.matched_rules) ? ext.matched_rules : [],
    honeyLoot: Boolean(ext.honey_loot_triggered),
    mitreTactic: ext.mitre_tactic || undefined,
    mitreTechnique: ext.mitre_technique || undefined,
    owaspLlm: ext.owasp_llm || undefined,
    reason: ev?.finding_info?.desc || undefined,
  }
}

export function createTransportAdapter(): TransportAdapter {
  const win = window as TauriWindow
  if (win.__TAURI_INTERNALS__?.invoke) {
    return new TauriIpcAdapter()
  }
  return new HttpWsAdapter('')
}
