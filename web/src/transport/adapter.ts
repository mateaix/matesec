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

export interface SecurityExpertItem {
  id: string
  name: string
  role: string
  defense_mode: string
  hitl_policy: string
  dlp_enabled: boolean
  description: string
  enabled_skills: string[]
  builtin: boolean
  enabled: boolean
  avatar_color: string
  system_prompt: string
  model_profile: string
  reasoning_effort: string
  temperature?: number
  max_iters?: number
  tool_call_run_limit?: number
  allowed_tools: string[]
  mcp_servers: string[]
  tags: string[]
  updated_at_ms: number
}

export interface SecurityTeamItem {
  id: string
  name: string
  description: string
  lead_expert_id: string
  member_expert_ids: string[]
  routing_strategy: string
  builtin: boolean
  enabled: boolean
  updated_at_ms: number
}

export interface TeamRunResult {
  ok: boolean
  team_id: string
  team_name: string
  strategy: string
  members: string[]
  threat_level: string
  posture_score: number
  summary: string
  generated_at: string
}

export interface ModelSpecItem {
  id: string
  display_name: string
  capabilities: string[]
  context_window: number
  max_output_tokens: number
  supports_reasoning: boolean
  reasoning_efforts: string[]
  default_effort?: string
}

export interface ProviderPresetItem {
  id: string
  name: string
  protocol: string
  default_base_url: string
  requires_api_key: boolean
  description: string
  category: string
  region?: 'cn' | 'global' | 'local' | string
  api_key_prefix?: string
  docs_url?: string
  tags?: string[]
  models: ModelSpecItem[]
}

export interface FetchModelsResultItem {
  ok: boolean
  fetched: number
  models: ModelSpecItem[]
  message: string
}

export interface ModelProviderItem {
  id: string
  preset_id: string
  name: string
  protocol: string
  base_url: string
  api_key: string
  enabled: boolean
  timeout_ms: number
  models: ModelSpecItem[]
  health_status: string
  last_latency_ms: number
  last_checked_ms: number
}

export interface ProbeResultItem {
  ok: boolean
  status: string
  latency_ms: number
  message: string
}

export interface ModelRefItem {
  provider_id: string
  model_id: string
}

export interface ActiveModelPoolItem {
  primary: ModelRefItem
  fast: ModelRefItem
  embedding?: ModelRefItem
  fallback_chain: ModelRefItem[]
}

export interface RetryBudgetItem {
  enabled: boolean
  max_retries: number
  initial_delay_ms: number
  max_delay_ms: number
}

export interface RuntimeLimitsItem {
  max_iters: number
  max_input_tokens: number
  temperature: number
  top_p: number
  max_tokens: number
  tool_call_limit_enabled: boolean
  tool_call_run_limit: number
  turn_resume_max_attempts: number
  model_retry: RetryBudgetItem
  tool_retry: RetryBudgetItem
}

export interface CompactionConfigItem {
  enabled: boolean
  threshold_ratio: number
  keep_recent_turns: number
  auto_summarize: boolean
}

export interface ToolGuardRuleItem {
  id: string
  name: string
  pattern: string
  action: 'allow' | 'confirm' | 'block'
  severity: string
  category: string
  reason: string
  enabled: boolean
}

export interface HarnessConfigItem {
  runtime_limits: RuntimeLimitsItem
  compaction: CompactionConfigItem
  hitl_mode: string
  sandbox_mode: string
  checkpoint_enabled: boolean
  telemetry_enabled: boolean
  tool_guard_rules: ToolGuardRuleItem[]
}

export interface HarnessTraceStepItem {
  middleware: string
  status: string
  detail: string
  latency_us: number
}

export interface HarnessTraceItem {
  trace_id: string
  created_at_ms: number
  outcome: string
  blocked_by_rule?: string
  compacted: boolean
  total_duration_us: number
  steps: HarnessTraceStepItem[]
}

export interface HarnessDryRunInput {
  tool_name: string
  command_or_args: string
  consecutive_calls: number
  estimated_input_tokens: number
  expert_id?: string
}

export interface SecuritySlmItem {
  id: string
  name: string
  vendor: string
  runtime: string
  quantization: string
  params: string
  size_mb: number
  est_cpu_latency_ms: number
  languages: string
  mcp_roles: string[]
  hf_repo: string
  ollama_tag?: string
  recommended: boolean
  description: string
}

export interface SlmActiveConfigItem {
  active_model_id: string
  endpoint_override: string
  timeout_ms: number
  fallback_enabled: boolean
  updated_at_ms?: number
}

export interface SecurityVendorTemplateItem {
  id: string
  vendor: string
  product: string
  region: 'cn' | 'global' | 'oss' | string
  category: string
  protocols: string[]
  default_format: string
  default_endpoint: string
  auth_type: string
  supports_mcp: boolean
  description: string
}

export interface VendorConnectorItem {
  id: string
  vendor_id: string
  name: string
  vendor: string
  product: string
  region: string
  category: string
  endpoint: string
  format: string
  api_token: string
  enabled: boolean
  auto_dispatch: boolean
  health_status: string
  last_latency_ms: number
  dispatched_count: number
  updated_at_ms: number
}

export interface VendorDispatchResult {
  ok: boolean
  connector_id: string
  product: string
  format: string
  payload: string
  dispatched_count: number
}

export interface McpServerItem {
  id: string
  name: string
  transport: string
  endpoint: string
  bound_slm_id: string
  defense_action: string
  guard_tool_poisoning: boolean
  guard_rug_pull: boolean
  enabled: boolean
  tools: string[]
  health_status: string
  last_latency_ms: number
  inspected_count: number
  blocked_count: number
  updated_at_ms: number
}

export interface SlmCategoryScoreItem {
  category: string
  score: number
}

export interface McpGuardLogItem {
  trace_id: string
  created_at_ms: number
  server_id: string
  method: string
  tool_name: string
  session_id: string
  model_id: string
  runtime_mode: string
  latency_us: number
  risk_score: number
  action: string
  categories: SlmCategoryScoreItem[]
  matched_signals: string[]
  sanitized_preview?: string
  explanation: string
  harness_outcome: string
  assigned_expert_id: string
  assigned_expert_name: string
  recommended_playbook: string[]
  vendor_fanout: { connector_id: string; product: string; format: string; payload_preview: string }[]
}

export interface McpInspectInput {
  server_id: string
  method?: string
  tool_name: string
  payload: string
  slm_model_id?: string
  session_id?: string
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
  // Agent Studio: Experts & Teams
  listExperts(): Promise<SecurityExpertItem[]>
  saveExpert(expert: SecurityExpertItem, isNew?: boolean): Promise<SecurityExpertItem>
  cloneExpert(id: string, newId?: string, newName?: string): Promise<SecurityExpertItem>
  toggleExpert(id: string, enabled: boolean): Promise<SecurityExpertItem>
  deleteExpert(id: string): Promise<{ ok: boolean; message?: string }>
  listTeams(): Promise<SecurityTeamItem[]>
  saveTeam(team: SecurityTeamItem, isNew?: boolean): Promise<SecurityTeamItem>
  deleteTeam(id: string): Promise<{ ok: boolean; message?: string }>
  runTeam(id: string): Promise<TeamRunResult>
  // Agent Studio: Models & Providers
  listProviderPresets(): Promise<ProviderPresetItem[]>
  listModelProviders(): Promise<ModelProviderItem[]>
  saveModelProvider(provider: ModelProviderItem, isNew?: boolean): Promise<ModelProviderItem>
  deleteModelProvider(id: string): Promise<{ ok: boolean; message?: string }>
  probeModelProvider(id: string): Promise<ProbeResultItem>
  fetchProviderModels(id: string): Promise<FetchModelsResultItem>
  getActiveModelPool(): Promise<ActiveModelPoolItem>
  saveActiveModelPool(pool: ActiveModelPoolItem): Promise<ActiveModelPoolItem>
  // Agent Studio: Harness
  getHarnessConfig(): Promise<HarnessConfigItem>
  saveHarnessConfig(cfg: HarnessConfigItem): Promise<HarnessConfigItem>
  resetToolGuardRules(): Promise<HarnessConfigItem>
  runHarnessDryRun(input: HarnessDryRunInput): Promise<HarnessTraceItem>
  listHarnessTraces(limit?: number): Promise<HarnessTraceItem[]>
  // Security SLMs, 30 Global/CN Vendors & Real-Time MCP Bridge
  listSecuritySlms(): Promise<SecuritySlmItem[]>
  getActiveSlm(): Promise<SlmActiveConfigItem>
  saveActiveSlm(cfg: SlmActiveConfigItem): Promise<SlmActiveConfigItem>
  listVendorCatalog(region?: string): Promise<SecurityVendorTemplateItem[]>
  listVendorConnectors(): Promise<VendorConnectorItem[]>
  saveVendorConnector(conn: VendorConnectorItem, isNew?: boolean): Promise<VendorConnectorItem>
  deleteVendorConnector(id: string): Promise<{ ok: boolean; message?: string }>
  probeVendorConnector(id: string): Promise<ProbeResultItem>
  dispatchVendorTest(id: string, summary?: string, mitre?: string): Promise<VendorDispatchResult>
  listMcpServers(): Promise<McpServerItem[]>
  saveMcpServer(srv: McpServerItem, isNew?: boolean): Promise<McpServerItem>
  deleteMcpServer(id: string): Promise<{ ok: boolean; message?: string }>
  probeMcpServer(id: string): Promise<ProbeResultItem>
  inspectMcpRealtime(input: McpInspectInput): Promise<McpGuardLogItem>
  listMcpGuardLogs(limit?: number): Promise<McpGuardLogItem[]>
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

  async listExperts(): Promise<SecurityExpertItem[]> { return [] }
  async saveExpert(expert: SecurityExpertItem): Promise<SecurityExpertItem> { return expert }
  async cloneExpert(): Promise<SecurityExpertItem> { throw new Error('hub-only') }
  async toggleExpert(): Promise<SecurityExpertItem> { throw new Error('hub-only') }
  async deleteExpert() { return { ok: false, message: 'hub-only' } }
  async listTeams(): Promise<SecurityTeamItem[]> { return [] }
  async saveTeam(team: SecurityTeamItem): Promise<SecurityTeamItem> { return team }
  async deleteTeam() { return { ok: false, message: 'hub-only' } }
  async runTeam(): Promise<TeamRunResult> { throw new Error('hub-only') }
  async listProviderPresets(): Promise<ProviderPresetItem[]> { return [] }
  async listModelProviders(): Promise<ModelProviderItem[]> { return [] }
  async saveModelProvider(provider: ModelProviderItem): Promise<ModelProviderItem> { return provider }
  async deleteModelProvider() { return { ok: false, message: 'hub-only' } }
  async probeModelProvider(): Promise<ProbeResultItem> {
    return { ok: true, status: 'healthy', latency_ms: 0, message: 'offline-local' }
  }
  async fetchProviderModels(): Promise<FetchModelsResultItem> {
    return { ok: false, fetched: 0, models: [], message: 'hub-only' }
  }
  async getActiveModelPool(): Promise<ActiveModelPoolItem> {
    return {
      primary: { provider_id: 'offline-heuristic', model_id: 'matesec-l3-guard' },
      fast: { provider_id: 'offline-heuristic', model_id: 'matesec-l3-guard' },
      fallback_chain: [],
    }
  }
  async saveActiveModelPool(pool: ActiveModelPoolItem): Promise<ActiveModelPoolItem> { return pool }
  async getHarnessConfig(): Promise<HarnessConfigItem> { throw new Error('hub-only') }
  async saveHarnessConfig(cfg: HarnessConfigItem): Promise<HarnessConfigItem> { return cfg }
  async resetToolGuardRules(): Promise<HarnessConfigItem> { throw new Error('hub-only') }
  async runHarnessDryRun(): Promise<HarnessTraceItem> { throw new Error('hub-only') }
  async listHarnessTraces(): Promise<HarnessTraceItem[]> { return [] }
  async listSecuritySlms(): Promise<SecuritySlmItem[]> { return [] }
  async getActiveSlm(): Promise<SlmActiveConfigItem> {
    return { active_model_id: 'qwen3guard-stream-0.6b', endpoint_override: '', timeout_ms: 300, fallback_enabled: true }
  }
  async saveActiveSlm(cfg: SlmActiveConfigItem): Promise<SlmActiveConfigItem> { return cfg }
  async listVendorCatalog(): Promise<SecurityVendorTemplateItem[]> { return [] }
  async listVendorConnectors(): Promise<VendorConnectorItem[]> { return [] }
  async saveVendorConnector(conn: VendorConnectorItem): Promise<VendorConnectorItem> { return conn }
  async deleteVendorConnector() { return { ok: false, message: 'hub-only' } }
  async probeVendorConnector(): Promise<ProbeResultItem> { return { ok: false, status: 'offline', latency_ms: 0, message: 'hub-only' } }
  async dispatchVendorTest(): Promise<VendorDispatchResult> { throw new Error('hub-only') }
  async listMcpServers(): Promise<McpServerItem[]> { return [] }
  async saveMcpServer(srv: McpServerItem): Promise<McpServerItem> { return srv }
  async deleteMcpServer() { return { ok: false, message: 'hub-only' } }
  async probeMcpServer(): Promise<ProbeResultItem> { return { ok: false, status: 'offline', latency_ms: 0, message: 'hub-only' } }
  async inspectMcpRealtime(): Promise<McpGuardLogItem> { throw new Error('hub-only') }
  async listMcpGuardLogs(): Promise<McpGuardLogItem[]> { return [] }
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

  private async requestJson<T>(url: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${this.baseUrl}${url}`, init)
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(String((data as any)?.error ?? `HTTP ${res.status}`))
    return data as T
  }

  async listExperts(): Promise<SecurityExpertItem[]> {
    const data = await this.requestJson<{ experts?: SecurityExpertItem[] }>('/api/v1/experts')
    return Array.isArray(data.experts) ? data.experts : []
  }

  async saveExpert(expert: SecurityExpertItem, isNew = false): Promise<SecurityExpertItem> {
    const url = isNew ? '/api/v1/experts' : `/api/v1/experts/${encodeURIComponent(expert.id)}`
    return this.requestJson<SecurityExpertItem>(url, {
      method: isNew ? 'POST' : 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(expert),
    })
  }

  async cloneExpert(id: string, newId?: string, newName?: string): Promise<SecurityExpertItem> {
    return this.requestJson<SecurityExpertItem>(`/api/v1/experts/${encodeURIComponent(id)}/clone`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ new_id: newId ?? '', new_name: newName ?? '' }),
    })
  }

  async toggleExpert(id: string, enabled: boolean): Promise<SecurityExpertItem> {
    return this.requestJson<SecurityExpertItem>(`/api/v1/experts/${encodeURIComponent(id)}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    })
  }

  async deleteExpert(id: string): Promise<{ ok: boolean; message?: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/experts/${encodeURIComponent(id)}`, { method: 'DELETE' })
    const data = await res.json().catch(() => ({}))
    return { ok: res.ok, message: data.error ? String(data.error) : undefined }
  }

  async listTeams(): Promise<SecurityTeamItem[]> {
    const data = await this.requestJson<{ teams?: SecurityTeamItem[] }>('/api/v1/teams')
    return Array.isArray(data.teams) ? data.teams : []
  }

  async saveTeam(team: SecurityTeamItem, isNew = false): Promise<SecurityTeamItem> {
    const url = isNew ? '/api/v1/teams' : `/api/v1/teams/${encodeURIComponent(team.id)}`
    return this.requestJson<SecurityTeamItem>(url, {
      method: isNew ? 'POST' : 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(team),
    })
  }

  async deleteTeam(id: string): Promise<{ ok: boolean; message?: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/teams/${encodeURIComponent(id)}`, { method: 'DELETE' })
    const data = await res.json().catch(() => ({}))
    return { ok: res.ok, message: data.error ? String(data.error) : undefined }
  }

  async runTeam(id: string): Promise<TeamRunResult> {
    return this.requestJson<TeamRunResult>(`/api/v1/teams/${encodeURIComponent(id)}/run`, { method: 'POST' })
  }

  async listProviderPresets(): Promise<ProviderPresetItem[]> {
    const data = await this.requestJson<{ presets?: ProviderPresetItem[] }>('/api/v1/models/presets')
    return Array.isArray(data.presets) ? data.presets : []
  }

  async listModelProviders(): Promise<ModelProviderItem[]> {
    const data = await this.requestJson<{ providers?: ModelProviderItem[] }>('/api/v1/models/providers')
    return Array.isArray(data.providers) ? data.providers : []
  }

  async saveModelProvider(provider: ModelProviderItem, isNew = false): Promise<ModelProviderItem> {
    const url = isNew ? '/api/v1/models/providers' : `/api/v1/models/providers/${encodeURIComponent(provider.id)}`
    return this.requestJson<ModelProviderItem>(url, {
      method: isNew ? 'POST' : 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(provider),
    })
  }

  async deleteModelProvider(id: string): Promise<{ ok: boolean; message?: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/models/providers/${encodeURIComponent(id)}`, { method: 'DELETE' })
    const data = await res.json().catch(() => ({}))
    return { ok: res.ok, message: data.error ? String(data.error) : undefined }
  }

  async probeModelProvider(id: string): Promise<ProbeResultItem> {
    return this.requestJson<ProbeResultItem>(`/api/v1/models/providers/${encodeURIComponent(id)}/probe`, {
      method: 'POST',
    })
  }

  async fetchProviderModels(id: string): Promise<FetchModelsResultItem> {
    return this.requestJson<FetchModelsResultItem>(`/api/v1/models/providers/${encodeURIComponent(id)}/fetch-models`, {
      method: 'POST',
    })
  }

  async getActiveModelPool(): Promise<ActiveModelPoolItem> {
    return this.requestJson<ActiveModelPoolItem>('/api/v1/models/pool')
  }

  async saveActiveModelPool(pool: ActiveModelPoolItem): Promise<ActiveModelPoolItem> {
    return this.requestJson<ActiveModelPoolItem>('/api/v1/models/pool', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(pool),
    })
  }

  async getHarnessConfig(): Promise<HarnessConfigItem> {
    return this.requestJson<HarnessConfigItem>('/api/v1/harness/config')
  }

  async saveHarnessConfig(cfg: HarnessConfigItem): Promise<HarnessConfigItem> {
    return this.requestJson<HarnessConfigItem>('/api/v1/harness/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfg),
    })
  }

  async resetToolGuardRules(): Promise<HarnessConfigItem> {
    return this.requestJson<HarnessConfigItem>('/api/v1/harness/guard/reset', { method: 'POST' })
  }

  async runHarnessDryRun(input: HarnessDryRunInput): Promise<HarnessTraceItem> {
    return this.requestJson<HarnessTraceItem>('/api/v1/harness/dry-run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
  }

  async listHarnessTraces(limit = 10): Promise<HarnessTraceItem[]> {
    const data = await this.requestJson<{ traces?: HarnessTraceItem[] }>(`/api/v1/harness/traces?limit=${limit}`)
    return Array.isArray(data.traces) ? data.traces : []
  }

  async listSecuritySlms(): Promise<SecuritySlmItem[]> {
    const data = await this.requestJson<{ slms?: SecuritySlmItem[] }>('/api/v1/slm/catalog')
    return Array.isArray(data.slms) ? data.slms : []
  }

  async getActiveSlm(): Promise<SlmActiveConfigItem> {
    return this.requestJson<SlmActiveConfigItem>('/api/v1/slm/active')
  }

  async saveActiveSlm(cfg: SlmActiveConfigItem): Promise<SlmActiveConfigItem> {
    return this.requestJson<SlmActiveConfigItem>('/api/v1/slm/active', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfg),
    })
  }

  async listVendorCatalog(region?: string): Promise<SecurityVendorTemplateItem[]> {
    const q = region && region !== 'all' ? `?region=${encodeURIComponent(region)}` : ''
    const data = await this.requestJson<{ vendors?: SecurityVendorTemplateItem[] }>(`/api/v1/vendors/catalog${q}`)
    return Array.isArray(data.vendors) ? data.vendors : []
  }

  async listVendorConnectors(): Promise<VendorConnectorItem[]> {
    const data = await this.requestJson<{ connectors?: VendorConnectorItem[] }>('/api/v1/vendors/connectors')
    return Array.isArray(data.connectors) ? data.connectors : []
  }

  async saveVendorConnector(conn: VendorConnectorItem, isNew = false): Promise<VendorConnectorItem> {
    const url = isNew ? '/api/v1/vendors/connectors' : `/api/v1/vendors/connectors/${encodeURIComponent(conn.id)}`
    return this.requestJson<VendorConnectorItem>(url, {
      method: isNew ? 'POST' : 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(conn),
    })
  }

  async deleteVendorConnector(id: string): Promise<{ ok: boolean; message?: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/vendors/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' })
    const data = await res.json().catch(() => ({}))
    return { ok: res.ok, message: data.error ? String(data.error) : undefined }
  }

  async probeVendorConnector(id: string): Promise<ProbeResultItem> {
    return this.requestJson<ProbeResultItem>(`/api/v1/vendors/connectors/${encodeURIComponent(id)}/probe`, {
      method: 'POST',
    })
  }

  async dispatchVendorTest(id: string, summary?: string, mitre?: string): Promise<VendorDispatchResult> {
    return this.requestJson<VendorDispatchResult>(`/api/v1/vendors/connectors/${encodeURIComponent(id)}/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ summary, mitre }),
    })
  }

  async listMcpServers(): Promise<McpServerItem[]> {
    const data = await this.requestJson<{ servers?: McpServerItem[] }>('/api/v1/mcp/servers')
    return Array.isArray(data.servers) ? data.servers : []
  }

  async saveMcpServer(srv: McpServerItem, isNew = false): Promise<McpServerItem> {
    const url = isNew ? '/api/v1/mcp/servers' : `/api/v1/mcp/servers/${encodeURIComponent(srv.id)}`
    return this.requestJson<McpServerItem>(url, {
      method: isNew ? 'POST' : 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(srv),
    })
  }

  async deleteMcpServer(id: string): Promise<{ ok: boolean; message?: string }> {
    const res = await fetch(`${this.baseUrl}/api/v1/mcp/servers/${encodeURIComponent(id)}`, { method: 'DELETE' })
    const data = await res.json().catch(() => ({}))
    return { ok: res.ok, message: data.error ? String(data.error) : undefined }
  }

  async probeMcpServer(id: string): Promise<ProbeResultItem> {
    return this.requestJson<ProbeResultItem>(`/api/v1/mcp/servers/${encodeURIComponent(id)}/probe`, {
      method: 'POST',
    })
  }

  async inspectMcpRealtime(input: McpInspectInput): Promise<McpGuardLogItem> {
    return this.requestJson<McpGuardLogItem>('/api/v1/mcp/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
  }

  async listMcpGuardLogs(limit = 15): Promise<McpGuardLogItem[]> {
    const data = await this.requestJson<{ logs?: McpGuardLogItem[] }>(`/api/v1/mcp/logs?limit=${limit}`)
    return Array.isArray(data.logs) ? data.logs : []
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
