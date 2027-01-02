/**
 * Unified TransportAdapter automatically switching between:
 * - Tauri v2 desktop IPC (when running inside the native shell)
 * - HTTPS/REST/WS (when served by the Go Hub control plane)
 */

import { authRequired, authenticated, getAdminToken, openAuthDialog } from '../composables/useAdminAuth'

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

export interface PolicyRuleItem {
  id: string
  name: string
  priority: number
  expr: string
  action: 'allow' | 'warn' | 'tarpit' | 'block' | string
  isolate_session: boolean
  tarpit_template: string
  severity: number
  description: string
  enabled: boolean
  builtin?: boolean
  updated_at_ms?: number
}

export interface PolicyTemplateItem {
  id: string
  category: string
  name: string
  name_zh: string
  priority: number
  expr: string
  action: string
  isolate_session: boolean
  tarpit_template: string
  severity: number
  description: string
  description_zh: string
}

export interface AllowlistItem {
  id: string
  kind: 'ip' | 'path_prefix'
  value: string
  note: string
  created_at_ms: number
}

export interface AlertWebhookItem {
  url: string
  enabled: boolean
  min_severity: number
  cooldown_secs: number
}

export interface TelemetryListener {
  process: string
  pid: string
  bind_addr: string
  port: number
  exposure: 'wildcard' | 'loopback' | string
  protected: boolean
  system_daemon: boolean
  risk: 'high' | 'medium' | 'safe' | string
  note: string
  first_seen_ms?: number
  observed_at_ms?: number
}

export interface TelemetryOutbound {
  direction: 'inbound' | 'outbound' | string
  process: string
  pid: string
  local_addr: string
  local_port: number
  remote_ip: string
  remote_port: number
  via_egress: boolean
  risk: 'critical' | 'high' | 'medium' | 'normal' | string
  risk_reason: string
  first_seen_ms?: number
  observed_at_ms?: number
}

export interface TelemetryProcessFanout {
  process: string
  pid: string
  peer_count: number
  sample_ports: number[]
  cleartext_count: number
  is_browser: boolean
  is_script_agent: boolean
  exceeds_fanout: boolean
}

export interface TelemetryMetaItem {
  name: string
  path: string
  category: string
  size: number
  mode_octal: string
  modified_secs: number
  risk: 'high' | 'normal' | string
}

export interface TelemetryCredHandle {
  process: string
  pid: string
  filename: string
  trusted: boolean
}

export interface TelemetryIntegrity {
  persistence_count: number
  shell_rc_count: number
  cred_dir_count: number
  persistence_items: TelemetryMetaItem[]
  shell_rc_items: TelemetryMetaItem[]
  cred_items: TelemetryMetaItem[]
  open_cred_handles: TelemetryCredHandle[]
}

export interface HostTelemetrySnapshot {
  agent_id?: string
  hostname: string
  os: string
  arch: string
  tags?: string[]
  updated_at_ms: number
  received_at_ms?: number
  online?: boolean
  age_secs?: number
  interval_secs: number
  egress_port: number
  fanout_threshold: number
  firewall_enabled: boolean | null
  listeners: TelemetryListener[]
  outbound: TelemetryOutbound[]
  outbound_summary: TelemetryProcessFanout[]
  integrity: TelemetryIntegrity
}

export interface HostTelemetryResponse {
  hosts: HostTelemetrySnapshot[]
  server_time_ms: number
}

export interface HostAllowlistItem {
  id: string
  hostname: string
  kind: 'process' | 'port' | 'process_port' | string
  value: string
  note: string
  created_at_ms: number
}

export interface HostActionItem {
  id: string
  hostname: string
  agent_id: string
  action_type: 'HOST_AUDIT_PROBE' | 'HOST_KILL_PID' | string
  target: string
  status: 'queued' | 'ok' | 'failed' | string
  message: string
  actor: string
  created_at_ms: number
  completed_at_ms: number
}

export interface HostAuditFindingItem {
  id: string
  severity: string
  category: string
  title: string
  detail: string
  remediation: string
}

export interface HostAuditReportItem {
  hostname: string
  os: string
  arch: string
  score: number
  findings: HostAuditFindingItem[]
  checked_at: string
  received_at_ms?: number
}

export interface PolicyDryRunResult {
  ok: boolean
  matched: boolean
  duration_us: number
  error?: string
}

export interface PolicyPublishResult {
  ok: boolean
  version: string
  etag: string
  rule_count: number
  dry_run_summary?: string[]
  error?: string
}

export interface JoinTokenItem {
  token_id: string
  label: string
  prefix: string
  role: string
  expires_at_ms: number
  max_uses: number
  used_count: number
  revoked: boolean
  created_at_ms: number
}

export interface JoinTokenCreateResult {
  ok: boolean
  token: JoinTokenItem
  plain_token: string
}

export interface AdminAuditLogItem {
  id: number
  timestamp_ms: number
  actor: string
  action: string
  target: string
  result: string
  detail: string
}

export interface DesktopConfigItem {
  listen_addr: string
  upstream_addr: string
  bundle_path: string
  hub_url: string
  auto_start_daemon: boolean
}

export interface DesktopDaemonStatusItem {
  running: boolean
  managed_pid: number | null
  socket_reachable: boolean
  binary_path: string | null
  listen_addr: string
  upstream_addr: string
  hub_url: string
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

export interface ProviderCircuitItem {
  provider_id: string
  state: 'closed' | 'open' | 'half_open' | string
  consecutive_failures: number
  last_error: string
  last_status_code?: number
  tripped_at_ms: number
  cooldown_until_ms: number
}

export interface KillChainEdgeItem {
  session_id: string
  step_index: number
  timestamp_ms: number
  tool: string
  path: string
  phase: string
  tainted: boolean
  entropy: number
  action: string
}

export interface KillChainRuleMatchItem {
  chain_id: string
  name: string
  severity: number
  phases_hit: string[]
  mitre_tactic: string
  mitre_technique: string
  owasp_llm: string
  risk_boost: number
  recommended_action: string
  isolate_session: boolean
}

export interface KillChainSessionItem {
  session_id: string
  classification: 'human_likely' | 'assisted_copilot' | 'autonomous_agent' | 'adversarial_swarm' | string
  bot_score: number
  call_count: number
  distinct_tools: number
  mean_interval_ms: number
  interval_cv: number
  avg_entropy: number
  retry_after_block_count: number
  last_blocked: boolean
  tainted: boolean
  isolated: boolean
  highest_phase: string
  active_chains: string[]
  matched_rule?: KillChainRuleMatchItem | null
  risk_score: number
  last_checkpoint_id?: string
  updated_at_ms: number
  edges: KillChainEdgeItem[]
}

export interface KillChainSummaryItem {
  tracked_sessions: number
  active_killchains: number
  autonomous_agents: number
  isolated_sessions: number
}

export interface KillChainIngestInput {
  session_id: string
  tool: string
  path?: string
  args?: string
  secret_hint?: boolean
  timestamp_ms?: number
}

export interface KillChainSimulateResult {
  scenario?: string
  session: KillChainSessionItem
  matched_rule?: KillChainRuleMatchItem | null
  checkpoint_id?: string
}

export interface StorageHealthItem {
  db_bytes: number
  wal_bytes: number
  ocsf_count: number
  runs_count: number
  checkpoints_count: number
  killchain_count: number
  mcp_logs_count: number
}

export interface RuntimeHealthItem {
  p50_us: number
  p95_us: number
  p99_us: number
  max_us: number
  total_samples: number
  goroutines: number
  heap_alloc_mb: number
  num_gc: number
  panic_recoveries: number
  burst_shed_count: number
  storage: StorageHealthItem
}

export interface SlimResultItem {
  pruned_events: number
  pruned_runs: number
  pruned_logs: number
  total_pruned: number
  health_after: StorageHealthItem
}

export interface RuntimeEventItem {
  event_id: string
  type: string
  run_id?: string
  title: string
  detail: string
  severity: 'info' | 'success' | 'warning' | 'critical' | string
  timestamp_ms: number
  data?: Record<string, unknown>
}

export interface ActiveRunHandleItem {
  run_id: string
  scenario_id: string
  session_id: string
  stage: string
  started_at_ms: number
}

export interface PatrolJobItem {
  id: string
  name: string
  kind: string
  description: string
  interval_sec: number
  enabled: boolean
  last_run_ms: number
  next_run_ms: number
  run_count: number
  last_status: string
  last_summary: string
  updated_at_ms: number
}

export interface ManagerStatusItem {
  state: 'running' | 'paused' | 'stopped' | string
  uptime_sec: number
  worker_count: number
  active_count: number
  queue_depth: number
  total_dispatched: number
  total_completed: number
  total_cancelled: number
  sse_subscribers: number
  active_handles: ActiveRunHandleItem[]
  recent_events: RuntimeEventItem[]
  summary?: RuntimeSummaryItem
}

export interface RuntimeSummaryItem {
  total_runs: number
  avg_reflex_us: number
  contained_count: number
  pending_approvals: number
  active_checkpoints: number
  reverted_checkpoints: number
  open_circuits: number
  active_route: string
  failover_active: boolean
  circuits: ProviderCircuitItem[]
}

export interface RunStageItem {
  stage: string
  status: string
  detail: string
  latency_us: number
}

export interface HarnessRunItem {
  run_id: string
  created_at_ms: number
  scenario_id: string
  session_id: string
  risk_score: number
  reflex_action: string
  status: string
  total_duration_us: number
  routed_model: string
  failover_used: boolean
  assigned_expert_id: string
  stages: RunStageItem[]
  checkpoint_ids: string[]
  approval_ids: string[]
  vendor_dispatches: number
}

export interface ActionCheckpointItem {
  checkpoint_id: string
  run_id: string
  action_kind: string
  target: string
  before_state_json: string
  after_state_json: string
  reversible: boolean
  reverted: boolean
  reverted_at_ms: number
  created_at_ms: number
}

export interface PendingApprovalItem {
  approval_id: string
  run_id: string
  action_kind: string
  target: string
  risk_score: number
  reason: string
  status: string
  decided_by: string
  created_at_ms: number
  decided_at_ms: number
}

export interface RapidRespondInput {
  scenario_id: string
  session_id?: string
  source_ip?: string
  tool_name: string
  payload: string
  hitl_mode?: 'ask' | 'smart' | 'allow_tools' | 'allow_all' | string
  target_host?: string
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
  bundleDownloadUrl(etag: string): string
  rollbackBundle(etag: string): Promise<{ ok: boolean; etag?: string; version?: string; error?: string }>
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
  // P0 Rapid-Response Harness Runtime
  getHarnessRuntimeSummary(): Promise<RuntimeSummaryItem>
  executeRapidResponse(input: RapidRespondInput): Promise<HarnessRunItem>
  listHarnessRuns(limit?: number): Promise<HarnessRunItem[]>
  listHarnessCheckpoints(limit?: number): Promise<ActionCheckpointItem[]>
  rollbackHarnessCheckpoint(id: string): Promise<{ ok: boolean; checkpoint: ActionCheckpointItem }>
  listHarnessApprovals(status?: 'all' | 'pending'): Promise<PendingApprovalItem[]>
  resolveHarnessApproval(id: string, decision: 'approve' | 'reject', decidedBy?: string): Promise<{ ok: boolean; approval: PendingApprovalItem; checkpoint?: ActionCheckpointItem }>
  tripFailoverCircuit(providerId?: string, statusCode?: number, reason?: string): Promise<{ ok: boolean; active_route: string; failover_active: boolean }>
  resetFailoverCircuit(providerId?: string): Promise<{ ok: boolean; active_route: string; failover_active: boolean }>

  // P0 #2 Cross-tool Stateful Kill-Chain & Agentic Behavioral Fingerprinting
  getKillChainSummary(): Promise<KillChainSummaryItem>
  listKillChainSessions(limit?: number): Promise<KillChainSessionItem[]>
  simulateKillChain(scenario: 'slow-exfil' | 'priv-esc' | 'swarm-probe' | 'benign-human'): Promise<KillChainSimulateResult>
  ingestKillChainStep(input: KillChainIngestInput): Promise<KillChainSimulateResult>
  isolateKillChainSession(sessionId: string): Promise<{ ok: boolean; session: KillChainSessionItem; checkpoint_id: string }>
  resetKillChainSession(sessionId: string): Promise<{ ok: boolean }>

  // Managed Go Harness Runtime Supervisor + Live SSE + 24x7 Patrols
  getHarnessManagerStatus(): Promise<ManagerStatusItem>
  pauseHarnessManager(): Promise<ManagerStatusItem>
  resumeHarnessManager(): Promise<ManagerStatusItem>
  scaleHarnessWorkers(workerCount: number): Promise<{ ok: boolean; worker_count: number; snapshot: ManagerStatusItem }>
  cancelHarnessRun(runId: string): Promise<{ ok: boolean; run: HarnessRunItem }>
  listPatrolJobs(): Promise<PatrolJobItem[]>
  updatePatrolJob(id: string, patch: { enabled?: boolean; interval_sec?: number }): Promise<PatrolJobItem>
  triggerPatrolJob(id: string): Promise<{ ok: boolean; patrol: PatrolJobItem }>
  getHarnessHealth(): Promise<RuntimeHealthItem>
  triggerStorageSlim(): Promise<SlimResultItem>
  subscribeHarnessEvents(
    onEvent: (event: RuntimeEventItem) => void,
    onSnapshot?: (snap: ManagerStatusItem) => void,
    onStatus?: (connected: boolean) => void,
  ): () => void

  // Governance & Control Plane (Milestone 1)
  listPolicyRules(): Promise<PolicyRuleItem[]>
  savePolicyRule(rule: PolicyRuleItem): Promise<{ ok: boolean; rule?: PolicyRuleItem; error?: string }>
  deletePolicyRule(id: string): Promise<{ ok: boolean }>
  dryRunPolicyRule(rule: PolicyRuleItem, sample?: Record<string, unknown>): Promise<PolicyDryRunResult>
  publishPolicyBundle(version?: string): Promise<PolicyPublishResult>
  listPolicyTemplates(): Promise<PolicyTemplateItem[]>
  installPolicyTemplate(id: string): Promise<{ ok: boolean; rule?: PolicyRuleItem; error?: string }>
  listAllowlist(): Promise<AllowlistItem[]>
  addAllowlistEntry(input: { kind: 'ip' | 'path_prefix'; value: string; note?: string }): Promise<{ ok: boolean; entry?: AllowlistItem; error?: string }>
  deleteAllowlistEntry(id: string): Promise<{ ok: boolean }>
  getAlertWebhook(): Promise<AlertWebhookItem>
  saveAlertWebhook(cfg: AlertWebhookItem): Promise<{ ok: boolean; config?: AlertWebhookItem; error?: string }>
  testAlertWebhook(): Promise<{ ok: boolean; error?: string }>
  listJoinTokens(): Promise<JoinTokenItem[]>
  createJoinToken(input: { label: string; role?: string; ttl_hours?: number; max_uses?: number }): Promise<JoinTokenCreateResult>
  revokeJoinToken(id: string): Promise<{ ok: boolean }>
  sendAgentCommand(agentId: string, type: 'RELOAD_BUNDLE' | 'PANIC_TOGGLE' | 'ISOLATE_SESSION' | 'SET_MODE', extra?: { enabled?: boolean; mode?: string; session_id?: string }): Promise<{ ok: boolean; message?: string }>
  deleteAgent(agentId: string): Promise<{ ok: boolean }>
  listAdminAuditLogs(limit?: number): Promise<AdminAuditLogItem[]>
  getHostTelemetry(): Promise<HostTelemetryResponse>
  listHostAllowlist(hostname?: string): Promise<HostAllowlistItem[]>
  addHostAllowlist(input: { hostname: string; kind: 'process' | 'port' | 'process_port'; value: string; note?: string }): Promise<{ ok: boolean; entry?: HostAllowlistItem; error?: string }>
  deleteHostAllowlist(id: string): Promise<{ ok: boolean }>
  triggerHostProbe(hostname: string): Promise<{ ok: boolean; action?: HostActionItem; error?: string }>
  triggerHostKill(input: { hostname: string; pid: number; process: string; reason?: string }): Promise<{ ok: boolean; action?: HostActionItem; error?: string }>
  listHostActions(hostname?: string, limit?: number): Promise<HostActionItem[]>
  getHostAuditReport(hostname: string): Promise<HostAuditReportItem | null>

  // Desktop Sidecar & Dual-Mode Bridge (Milestone 3)
  getDesktopDaemonStatus?(): Promise<DesktopDaemonStatusItem>
  startDesktopDaemon?(config?: DesktopConfigItem): Promise<DesktopDaemonStatusItem>
  stopDesktopDaemon?(): Promise<DesktopDaemonStatusItem>
  getDesktopConfig?(): Promise<DesktopConfigItem>
  saveDesktopConfig?(config: DesktopConfigItem): Promise<DesktopConfigItem>
  compactLocalStorage?(maxEvents?: number): Promise<{ ok: boolean; message: string }>
}

interface TauriWindow extends Window {
  __TAURI_INTERNALS__?: {
    invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>
  }
}

export class TauriIpcAdapter implements TransportAdapter {
  readonly kind = 'tauri-ipc' as const
  private remote: HttpWsAdapter | null = null
  private hubUrlLoaded = false

  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    const win = window as TauriWindow
    if (!win.__TAURI_INTERNALS__?.invoke) {
      throw new Error('Tauri IPC runtime unavailable')
    }
    return (await win.__TAURI_INTERNALS__.invoke(cmd, args)) as T
  }

  private async ensureRemote(): Promise<HttpWsAdapter | null> {
    if (!this.hubUrlLoaded) {
      this.hubUrlLoaded = true
      try {
        const cfg = await this.invoke<DesktopConfigItem>('get_desktop_config')
        const url = (cfg?.hub_url ?? '').trim().replace(/\/+$/, '')
        this.remote = url ? new HttpWsAdapter(url) : null
      } catch {
        this.remote = null
      }
    }
    return this.remote
  }

  async getDesktopDaemonStatus(): Promise<DesktopDaemonStatusItem> {
    return await this.invoke<DesktopDaemonStatusItem>('daemon_status')
  }

  async startDesktopDaemon(config?: DesktopConfigItem): Promise<DesktopDaemonStatusItem> {
    if (config) {
      const url = (config.hub_url ?? '').trim().replace(/\/+$/, '')
      this.remote = url ? new HttpWsAdapter(url) : null
      this.hubUrlLoaded = true
    }
    return await this.invoke<DesktopDaemonStatusItem>('daemon_start', config ? { config } : undefined)
  }

  async stopDesktopDaemon(): Promise<DesktopDaemonStatusItem> {
    return await this.invoke<DesktopDaemonStatusItem>('daemon_stop')
  }

  async getDesktopConfig(): Promise<DesktopConfigItem> {
    return await this.invoke<DesktopConfigItem>('get_desktop_config')
  }

  async saveDesktopConfig(config: DesktopConfigItem): Promise<DesktopConfigItem> {
    const saved = await this.invoke<DesktopConfigItem>('save_desktop_config', { config })
    const url = (saved?.hub_url ?? '').trim().replace(/\/+$/, '')
    this.remote = url ? new HttpWsAdapter(url) : null
    this.hubUrlLoaded = true
    return saved
  }

  async compactLocalStorage(maxEvents = 50_000): Promise<{ ok: boolean; message: string }> {
    const raw = await this.invoke<Record<string, any>>('compact_storage', { maxEvents })
    return { ok: Boolean(raw?.ok), message: String(raw?.message ?? '') }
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
    const r = await this.ensureRemote()
    return r ? r.listAgents() : []
  }

  async listEvents(limit = 80): Promise<SecurityEvent[]> {
    const raw = await this.invoke<Record<string, any>>('list_events', { limit })
    const items: any[] = raw?.data?.events ?? []
    return items.map(mapOcsfEvent)
  }

  async getThreatIntel(): Promise<ThreatIntelSummary> {
    try {
      const raw = await this.invoke<Record<string, any>>('get_threat_intel')
      const d = raw?.data ?? {}
      return {
        totalEventsAnalyzed: Number(d.total_events_analyzed ?? 0),
        honeyLootHits: Number(d.honey_loot_hits ?? 0),
        byMitreTechnique: d.by_mitre_technique ?? {},
        byOwaspLlm: d.by_owasp_llm ?? {},
        byAction: d.by_action ?? {},
      }
    } catch {
      const r = await this.ensureRemote()
      if (r) return r.getThreatIntel()
      return { totalEventsAnalyzed: 0, honeyLootHits: 0, byMitreTechnique: {}, byOwaspLlm: {}, byAction: {} }
    }
  }

  async listBundleHistory(): Promise<BundleHistoryItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listBundleHistory() : []
  }

  bundleDownloadUrl(etag: string): string {
    return this.remote ? this.remote.bundleDownloadUrl(etag) : ''
  }

  async rollbackBundle(etag: string): Promise<{ ok: boolean; etag?: string; version?: string; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.rollbackBundle(etag) : { ok: false, error: 'hub-only' }
  }

  async broadcastReload(): Promise<{ ok: boolean; etag?: string; message: string }> {
    const r = await this.ensureRemote()
    return r ? r.broadcastReload() : { ok: true, message: 'local' }
  }

  async isolateSession(sessionId: string): Promise<{ ok: boolean; message: string }> {
    const raw = await this.invoke<Record<string, any>>('isolate_session', { sessionId })
    return { ok: Boolean(raw?.ok), message: String(raw?.message ?? sessionId) }
  }

  async simulateAttack(): Promise<{ ok: boolean; message: string }> {
    const r = await this.ensureRemote()
    return r ? r.simulateAttack() : { ok: false, message: 'hub-only' }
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
  async getHarnessRuntimeSummary(): Promise<RuntimeSummaryItem> {
    return { total_runs: 0, avg_reflex_us: 0, contained_count: 0, pending_approvals: 0, active_checkpoints: 0, reverted_checkpoints: 0, open_circuits: 0, active_route: 'offline-heuristic/matesec-l3-guard', failover_active: false, circuits: [] }
  }
  async executeRapidResponse(): Promise<HarnessRunItem> { throw new Error('hub-only') }
  async listHarnessRuns(): Promise<HarnessRunItem[]> { return [] }
  async listHarnessCheckpoints(): Promise<ActionCheckpointItem[]> { return [] }
  async rollbackHarnessCheckpoint(): Promise<{ ok: boolean; checkpoint: ActionCheckpointItem }> { throw new Error('hub-only') }
  async listHarnessApprovals(): Promise<PendingApprovalItem[]> { return [] }
  async resolveHarnessApproval(): Promise<{ ok: boolean; approval: PendingApprovalItem; checkpoint?: ActionCheckpointItem }> { throw new Error('hub-only') }
  async tripFailoverCircuit(): Promise<{ ok: boolean; active_route: string; failover_active: boolean }> { throw new Error('hub-only') }
  async resetFailoverCircuit(): Promise<{ ok: boolean; active_route: string; failover_active: boolean }> { throw new Error('hub-only') }

  async getKillChainSummary(): Promise<KillChainSummaryItem> {
    return { tracked_sessions: 0, active_killchains: 0, autonomous_agents: 0, isolated_sessions: 0 }
  }
  async listKillChainSessions(): Promise<KillChainSessionItem[]> { return [] }
  async simulateKillChain(): Promise<KillChainSimulateResult> { throw new Error('hub-only') }
  async ingestKillChainStep(): Promise<KillChainSimulateResult> { throw new Error('hub-only') }
  async isolateKillChainSession(): Promise<{ ok: boolean; session: KillChainSessionItem; checkpoint_id: string }> { throw new Error('hub-only') }
  async resetKillChainSession(): Promise<{ ok: boolean }> { throw new Error('hub-only') }

  async getHarnessManagerStatus(): Promise<ManagerStatusItem> {
    return {
      state: 'stopped', uptime_sec: 0, worker_count: 0, active_count: 0, queue_depth: 0,
      total_dispatched: 0, total_completed: 0, total_cancelled: 0, sse_subscribers: 0,
      active_handles: [], recent_events: [],
    }
  }
  async pauseHarnessManager(): Promise<ManagerStatusItem> { throw new Error('hub-only') }
  async resumeHarnessManager(): Promise<ManagerStatusItem> { throw new Error('hub-only') }
  async scaleHarnessWorkers(): Promise<{ ok: boolean; worker_count: number; snapshot: ManagerStatusItem }> { throw new Error('hub-only') }
  async cancelHarnessRun(): Promise<{ ok: boolean; run: HarnessRunItem }> { throw new Error('hub-only') }
  async listPatrolJobs(): Promise<PatrolJobItem[]> { return [] }
  async updatePatrolJob(): Promise<PatrolJobItem> { throw new Error('hub-only') }
  async triggerPatrolJob(): Promise<{ ok: boolean; patrol: PatrolJobItem }> { throw new Error('hub-only') }
  async getHarnessHealth(): Promise<RuntimeHealthItem> {
    return {
      p50_us: 0, p95_us: 0, p99_us: 0, max_us: 0, total_samples: 0,
      goroutines: 0, heap_alloc_mb: 0, num_gc: 0, panic_recoveries: 0, burst_shed_count: 0,
      storage: { db_bytes: 0, wal_bytes: 0, ocsf_count: 0, runs_count: 0, checkpoints_count: 0, killchain_count: 0, mcp_logs_count: 0 },
    }
  }
  async triggerStorageSlim(): Promise<SlimResultItem> { throw new Error('hub-only') }
  subscribeHarnessEvents(): () => void { return () => {} }

  async listPolicyRules(): Promise<PolicyRuleItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listPolicyRules() : []
  }
  async savePolicyRule(rule: PolicyRuleItem): Promise<{ ok: boolean; rule?: PolicyRuleItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.savePolicyRule(rule) : { ok: false, error: 'hub-only' }
  }
  async deletePolicyRule(id: string): Promise<{ ok: boolean }> {
    const r = await this.ensureRemote()
    return r ? r.deletePolicyRule(id) : { ok: false }
  }
  async dryRunPolicyRule(rule: PolicyRuleItem, sample?: Record<string, unknown>): Promise<PolicyDryRunResult> {
    const r = await this.ensureRemote()
    return r ? r.dryRunPolicyRule(rule, sample) : { ok: false, matched: false, duration_us: 0, error: 'hub-only' }
  }
  async publishPolicyBundle(version?: string): Promise<PolicyPublishResult> {
    const r = await this.ensureRemote()
    return r ? r.publishPolicyBundle(version) : { ok: false, version: '', etag: '', rule_count: 0, error: 'hub-only' }
  }
  async listPolicyTemplates(): Promise<PolicyTemplateItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listPolicyTemplates() : []
  }
  async installPolicyTemplate(id: string): Promise<{ ok: boolean; rule?: PolicyRuleItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.installPolicyTemplate(id) : { ok: false, error: 'hub-only' }
  }
  async listAllowlist(): Promise<AllowlistItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listAllowlist() : []
  }
  async addAllowlistEntry(input: { kind: 'ip' | 'path_prefix'; value: string; note?: string }): Promise<{ ok: boolean; entry?: AllowlistItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.addAllowlistEntry(input) : { ok: false, error: 'hub-only' }
  }
  async deleteAllowlistEntry(id: string): Promise<{ ok: boolean }> {
    const r = await this.ensureRemote()
    return r ? r.deleteAllowlistEntry(id) : { ok: false }
  }
  async getAlertWebhook(): Promise<AlertWebhookItem> {
    const r = await this.ensureRemote()
    return r ? r.getAlertWebhook() : { url: '', enabled: false, min_severity: 4, cooldown_secs: 60 }
  }
  async saveAlertWebhook(cfg: AlertWebhookItem): Promise<{ ok: boolean; config?: AlertWebhookItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.saveAlertWebhook(cfg) : { ok: false, error: 'hub-only' }
  }
  async testAlertWebhook(): Promise<{ ok: boolean; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.testAlertWebhook() : { ok: false, error: 'hub-only' }
  }
  async listJoinTokens(): Promise<JoinTokenItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listJoinTokens() : []
  }
  async createJoinToken(input: { label: string; role?: string; ttl_hours?: number; max_uses?: number }): Promise<JoinTokenCreateResult> {
    const r = await this.ensureRemote()
    if (!r) throw new Error('hub-only')
    return r.createJoinToken(input)
  }
  async revokeJoinToken(id: string): Promise<{ ok: boolean }> {
    const r = await this.ensureRemote()
    return r ? r.revokeJoinToken(id) : { ok: false }
  }
  async sendAgentCommand(
    agentId: string,
    type: 'RELOAD_BUNDLE' | 'PANIC_TOGGLE' | 'ISOLATE_SESSION' | 'SET_MODE',
    extra?: { enabled?: boolean; mode?: string; session_id?: string },
  ): Promise<{ ok: boolean; message?: string }> {
    const r = await this.ensureRemote()
    return r ? r.sendAgentCommand(agentId, type, extra) : { ok: false, message: 'hub-only' }
  }
  async deleteAgent(agentId: string): Promise<{ ok: boolean }> {
    const r = await this.ensureRemote()
    return r ? r.deleteAgent(agentId) : { ok: false }
  }
  async listAdminAuditLogs(limit = 50): Promise<AdminAuditLogItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listAdminAuditLogs(limit) : []
  }
  async getHostTelemetry(): Promise<HostTelemetryResponse> {
    const r = await this.ensureRemote()
    return r ? r.getHostTelemetry() : { hosts: [], server_time_ms: Date.now() }
  }
  async listHostAllowlist(hostname?: string): Promise<HostAllowlistItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listHostAllowlist(hostname) : []
  }
  async addHostAllowlist(input: { hostname: string; kind: 'process' | 'port' | 'process_port'; value: string; note?: string }): Promise<{ ok: boolean; entry?: HostAllowlistItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.addHostAllowlist(input) : { ok: false, error: 'hub-only' }
  }
  async deleteHostAllowlist(id: string): Promise<{ ok: boolean }> {
    const r = await this.ensureRemote()
    return r ? r.deleteHostAllowlist(id) : { ok: false }
  }
  async triggerHostProbe(hostname: string): Promise<{ ok: boolean; action?: HostActionItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.triggerHostProbe(hostname) : { ok: false, error: 'hub-only' }
  }
  async triggerHostKill(input: { hostname: string; pid: number; process: string; reason?: string }): Promise<{ ok: boolean; action?: HostActionItem; error?: string }> {
    const r = await this.ensureRemote()
    return r ? r.triggerHostKill(input) : { ok: false, error: 'hub-only' }
  }
  async listHostActions(hostname?: string, limit = 30): Promise<HostActionItem[]> {
    const r = await this.ensureRemote()
    return r ? r.listHostActions(hostname, limit) : []
  }
  async getHostAuditReport(hostname: string): Promise<HostAuditReportItem | null> {
    const r = await this.ensureRemote()
    return r ? r.getHostAuditReport(hostname) : null
  }
}

export class HttpWsAdapter implements TransportAdapter {
  readonly kind = 'http-ws' as const
  private readonly baseUrl: string

  constructor(baseUrl = '') {
    this.baseUrl = baseUrl
  }

  private async apiFetch(path: string, init?: RequestInit): Promise<Response> {
    const headers = new Headers(init?.headers)
    const token = getAdminToken()
    if (token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${token}`)
    }
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers })
    if (res.status === 401) {
      authRequired.value = true
      authenticated.value = false
      openAuthDialog(token.length > 0)
    }
    return res
  }

  async getStatus(): Promise<NodeStatus> {
    const res = await this.apiFetch(`/api/v1/status`)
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
    const res = await this.apiFetch(`/api/v1/agents`)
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
    const res = await this.apiFetch(`/api/v1/events?limit=${limit}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    const items: any[] = Array.isArray(data.events) ? data.events : []
    return items.map(mapOcsfEvent)
  }

  async getThreatIntel(): Promise<ThreatIntelSummary> {
    const res = await this.apiFetch(`/api/v1/threat-intel`)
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
    const res = await this.apiFetch(`/api/v1/bundles/history?limit=${limit}`)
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

  bundleDownloadUrl(etag: string): string {
    return `${this.baseUrl}/api/v1/bundles/download?etag=${encodeURIComponent(etag)}`
  }

  async rollbackBundle(etag: string): Promise<{ ok: boolean; etag?: string; version?: string; error?: string }> {
    const res = await this.apiFetch(`/api/v1/bundles/rollback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ etag }),
    })
    return await res.json()
  }

  async broadcastReload(): Promise<{ ok: boolean; etag?: string; message: string }> {
    const res = await this.apiFetch(`/api/v1/control/broadcast-reload`, { method: 'POST' })
    const data = await res.json()
    return { ok: res.ok, etag: data.etag ? String(data.etag) : undefined, message: String(data.etag ?? '') }
  }

  async isolateSession(sessionId: string): Promise<{ ok: boolean; message: string }> {
    const res = await this.apiFetch(`/api/v1/control/isolate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, agent_id: '*' }),
    })
    const data = await res.json()
    return { ok: res.ok, message: String(data.message ?? sessionId) }
  }

  async simulateAttack(): Promise<{ ok: boolean; message: string }> {
    const res = await this.apiFetch(`/api/v1/demo/simulate`, { method: 'POST' })
    const data = await res.json()
    return { ok: res.ok, message: String(data.message ?? '') }
  }

  async loadPolicy(path: string): Promise<{ ok: boolean; message: string }> {
    const res = await this.apiFetch(`/api/v1/bundles/compile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bundle_dir: path }),
    })
    const data = await res.json()
    return { ok: res.ok, message: String(data.error ?? data.etag ?? data.version ?? '') }
  }

  async setPanic(enabled: boolean, mode: 'block_all' | 'passthrough' = 'block_all') {
    const res = await this.apiFetch(`/api/v1/control/panic`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled, mode }),
    })
    const data = await res.json()
    return { ok: res.ok, message: String(data.message ?? '') }
  }

  private async requestJson<T>(url: string, init?: RequestInit): Promise<T> {
    const res = await this.apiFetch(`${url}`, init)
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
    const res = await this.apiFetch(`/api/v1/experts/${encodeURIComponent(id)}`, { method: 'DELETE' })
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
    const res = await this.apiFetch(`/api/v1/teams/${encodeURIComponent(id)}`, { method: 'DELETE' })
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
    const res = await this.apiFetch(`/api/v1/models/providers/${encodeURIComponent(id)}`, { method: 'DELETE' })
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
    const res = await this.apiFetch(`/api/v1/vendors/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' })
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
    const res = await this.apiFetch(`/api/v1/mcp/servers/${encodeURIComponent(id)}`, { method: 'DELETE' })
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

  async getHarnessRuntimeSummary(): Promise<RuntimeSummaryItem> {
    return this.requestJson<RuntimeSummaryItem>('/api/v1/harness/runtime/summary')
  }

  async executeRapidResponse(input: RapidRespondInput): Promise<HarnessRunItem> {
    return this.requestJson<HarnessRunItem>('/api/v1/harness/respond', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
  }

  async listHarnessRuns(limit = 15): Promise<HarnessRunItem[]> {
    const data = await this.requestJson<{ runs?: HarnessRunItem[] }>(`/api/v1/harness/runs?limit=${limit}`)
    return Array.isArray(data.runs) ? data.runs : []
  }

  async listHarnessCheckpoints(limit = 20): Promise<ActionCheckpointItem[]> {
    const data = await this.requestJson<{ checkpoints?: ActionCheckpointItem[] }>(`/api/v1/harness/checkpoints?limit=${limit}`)
    return Array.isArray(data.checkpoints) ? data.checkpoints : []
  }

  async rollbackHarnessCheckpoint(id: string): Promise<{ ok: boolean; checkpoint: ActionCheckpointItem }> {
    return this.requestJson(`/api/v1/harness/checkpoints/${encodeURIComponent(id)}/rollback`, {
      method: 'POST',
    })
  }

  async listHarnessApprovals(status: 'all' | 'pending' = 'all'): Promise<PendingApprovalItem[]> {
    const data = await this.requestJson<{ approvals?: PendingApprovalItem[] }>(`/api/v1/harness/approvals?status=${status}`)
    return Array.isArray(data.approvals) ? data.approvals : []
  }

  async resolveHarnessApproval(id: string, decision: 'approve' | 'reject', decidedBy = 'operator') {
    return this.requestJson<{ ok: boolean; approval: PendingApprovalItem; checkpoint?: ActionCheckpointItem }>(
      `/api/v1/harness/approvals/${encodeURIComponent(id)}/resolve`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision, decided_by: decidedBy }),
      },
    )
  }

  async tripFailoverCircuit(providerId?: string, statusCode = 401, reason?: string) {
    return this.requestJson<{ ok: boolean; active_route: string; failover_active: boolean }>(
      '/api/v1/harness/failover/trip',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider_id: providerId ?? '', status_code: statusCode, reason: reason ?? '' }),
      },
    )
  }

  async resetFailoverCircuit(providerId?: string) {
    return this.requestJson<{ ok: boolean; active_route: string; failover_active: boolean }>(
      '/api/v1/harness/failover/reset',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider_id: providerId ?? '' }),
      },
    )
  }

  async getKillChainSummary(): Promise<KillChainSummaryItem> {
    return this.requestJson<KillChainSummaryItem>('/api/v1/killchain/summary')
  }

  async listKillChainSessions(limit = 30): Promise<KillChainSessionItem[]> {
    const data = await this.requestJson<{ sessions?: KillChainSessionItem[] }>(
      `/api/v1/killchain/sessions?limit=${limit}`,
    )
    return Array.isArray(data.sessions) ? data.sessions : []
  }

  async simulateKillChain(scenario: 'slow-exfil' | 'priv-esc' | 'swarm-probe' | 'benign-human'): Promise<KillChainSimulateResult> {
    return this.requestJson<KillChainSimulateResult>('/api/v1/killchain/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario }),
    })
  }

  async ingestKillChainStep(input: KillChainIngestInput): Promise<KillChainSimulateResult> {
    return this.requestJson<KillChainSimulateResult>('/api/v1/killchain/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
  }

  async isolateKillChainSession(sessionId: string): Promise<{ ok: boolean; session: KillChainSessionItem; checkpoint_id: string }> {
    return this.requestJson<{ ok: boolean; session: KillChainSessionItem; checkpoint_id: string }>(
      `/api/v1/killchain/sessions/${encodeURIComponent(sessionId)}/isolate`,
      { method: 'POST' },
    )
  }

  async resetKillChainSession(sessionId: string): Promise<{ ok: boolean }> {
    return this.requestJson<{ ok: boolean }>(
      `/api/v1/killchain/sessions/${encodeURIComponent(sessionId)}`,
      { method: 'DELETE' },
    )
  }

  async getHarnessManagerStatus(): Promise<ManagerStatusItem> {
    return this.requestJson<ManagerStatusItem>('/api/v1/harness/manager/status')
  }

  async pauseHarnessManager(): Promise<ManagerStatusItem> {
    return this.requestJson<ManagerStatusItem>('/api/v1/harness/manager/pause', { method: 'POST' })
  }

  async resumeHarnessManager(): Promise<ManagerStatusItem> {
    return this.requestJson<ManagerStatusItem>('/api/v1/harness/manager/resume', { method: 'POST' })
  }

  async scaleHarnessWorkers(workerCount: number): Promise<{ ok: boolean; worker_count: number; snapshot: ManagerStatusItem }> {
    return this.requestJson<{ ok: boolean; worker_count: number; snapshot: ManagerStatusItem }>(
      '/api/v1/harness/manager/workers',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ worker_count: workerCount }),
      },
    )
  }

  async cancelHarnessRun(runId: string): Promise<{ ok: boolean; run: HarnessRunItem }> {
    return this.requestJson<{ ok: boolean; run: HarnessRunItem }>(
      `/api/v1/harness/runs/${encodeURIComponent(runId)}/cancel`,
      { method: 'POST' },
    )
  }

  async listPatrolJobs(): Promise<PatrolJobItem[]> {
    const data = await this.requestJson<{ patrols?: PatrolJobItem[] }>('/api/v1/harness/patrols')
    return Array.isArray(data.patrols) ? data.patrols : []
  }

  async updatePatrolJob(id: string, patch: { enabled?: boolean; interval_sec?: number }): Promise<PatrolJobItem> {
    return this.requestJson<PatrolJobItem>(`/api/v1/harness/patrols/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    })
  }

  async triggerPatrolJob(id: string): Promise<{ ok: boolean; patrol: PatrolJobItem }> {
    return this.requestJson<{ ok: boolean; patrol: PatrolJobItem }>(
      `/api/v1/harness/patrols/${encodeURIComponent(id)}/run`,
      { method: 'POST' },
    )
  }

  async getHarnessHealth(): Promise<RuntimeHealthItem> {
    return this.requestJson<RuntimeHealthItem>('/api/v1/harness/manager/health')
  }

  async triggerStorageSlim(): Promise<SlimResultItem> {
    return this.requestJson<SlimResultItem>('/api/v1/harness/manager/slim', { method: 'POST' })
  }

  subscribeHarnessEvents(
    onEvent: (event: RuntimeEventItem) => void,
    onSnapshot?: (snap: ManagerStatusItem) => void,
    onStatus?: (connected: boolean) => void,
  ): () => void {
    if (typeof EventSource === 'undefined') {
      onStatus?.(false)
      return () => {}
    }
    const es = new EventSource(`${this.baseUrl}/api/v1/harness/events`)
    es.onopen = () => onStatus?.(true)
    es.onerror = () => onStatus?.(false)
    es.addEventListener('snapshot', (e: MessageEvent) => {
      try {
        const snap = JSON.parse(String(e.data)) as ManagerStatusItem
        onStatus?.(true)
        onSnapshot?.(snap)
      } catch {
        // Ignore malformed snapshot frame
      }
    })
    es.addEventListener('runtime', (e: MessageEvent) => {
      try {
        const ev = JSON.parse(String(e.data)) as RuntimeEventItem
        onEvent(ev)
      } catch {
        // Ignore malformed runtime frame
      }
    })
    return () => {
      es.close()
      onStatus?.(false)
    }
  }

  async listPolicyRules(): Promise<PolicyRuleItem[]> {
    const res = await this.apiFetch(`/api/v1/policies/rules`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.rules) ? data.rules : []
  }

  async savePolicyRule(rule: PolicyRuleItem): Promise<{ ok: boolean; rule?: PolicyRuleItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/policies/rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    })
    return await res.json()
  }

  async deletePolicyRule(id: string): Promise<{ ok: boolean }> {
    const res = await this.apiFetch(`/api/v1/policies/rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async dryRunPolicyRule(rule: PolicyRuleItem, sample?: Record<string, unknown>): Promise<PolicyDryRunResult> {
    const res = await this.apiFetch(`/api/v1/policies/dryrun`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule, sample: sample ?? {} }),
    })
    return await res.json()
  }

  async publishPolicyBundle(version?: string): Promise<PolicyPublishResult> {
    const res = await this.apiFetch(`/api/v1/policies/publish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ version: version ?? '' }),
    })
    return await res.json()
  }

  async listPolicyTemplates(): Promise<PolicyTemplateItem[]> {
    const res = await this.apiFetch(`/api/v1/policies/templates`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.templates) ? data.templates : []
  }

  async installPolicyTemplate(id: string): Promise<{ ok: boolean; rule?: PolicyRuleItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/policies/templates/${encodeURIComponent(id)}/install`, { method: 'POST' })
    return await res.json()
  }

  async listAllowlist(): Promise<AllowlistItem[]> {
    const res = await this.apiFetch(`/api/v1/policies/allowlist`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.entries) ? data.entries : []
  }

  async addAllowlistEntry(input: { kind: 'ip' | 'path_prefix'; value: string; note?: string }): Promise<{ ok: boolean; entry?: AllowlistItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/policies/allowlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
    return await res.json()
  }

  async deleteAllowlistEntry(id: string): Promise<{ ok: boolean }> {
    const res = await this.apiFetch(`/api/v1/policies/allowlist/${encodeURIComponent(id)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async getAlertWebhook(): Promise<AlertWebhookItem> {
    const res = await this.apiFetch(`/api/v1/alerts/webhook`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return data.config ?? { url: '', enabled: false, min_severity: 4, cooldown_secs: 60 }
  }

  async saveAlertWebhook(cfg: AlertWebhookItem): Promise<{ ok: boolean; config?: AlertWebhookItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/alerts/webhook`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfg),
    })
    return await res.json()
  }

  async testAlertWebhook(): Promise<{ ok: boolean; error?: string }> {
    const res = await this.apiFetch(`/api/v1/alerts/webhook/test`, { method: 'POST' })
    return await res.json()
  }

  async listJoinTokens(): Promise<JoinTokenItem[]> {
    const res = await this.apiFetch(`/api/v1/tokens`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.tokens) ? data.tokens : []
  }

  async createJoinToken(input: { label: string; role?: string; ttl_hours?: number; max_uses?: number }): Promise<JoinTokenCreateResult> {
    const res = await this.apiFetch(`/api/v1/tokens`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async revokeJoinToken(id: string): Promise<{ ok: boolean }> {
    const res = await this.apiFetch(`/api/v1/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async sendAgentCommand(
    agentId: string,
    type: 'RELOAD_BUNDLE' | 'PANIC_TOGGLE' | 'ISOLATE_SESSION' | 'SET_MODE',
    extra?: { enabled?: boolean; mode?: string; session_id?: string },
  ): Promise<{ ok: boolean; message?: string }> {
    const res = await this.apiFetch(`/api/v1/agents/${encodeURIComponent(agentId)}/command`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, ...(extra ?? {}) }),
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async deleteAgent(agentId: string): Promise<{ ok: boolean }> {
    const res = await this.apiFetch(`/api/v1/agents/${encodeURIComponent(agentId)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async listAdminAuditLogs(limit = 50): Promise<AdminAuditLogItem[]> {
    const res = await this.apiFetch(`/api/v1/audit/logs?limit=${limit}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.logs) ? data.logs : []
  }

  async getHostTelemetry(): Promise<HostTelemetryResponse> {
    const res = await this.apiFetch(`/api/v1/host/telemetry`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return {
      hosts: Array.isArray(data.hosts) ? data.hosts : [],
      server_time_ms: Number(data.server_time_ms ?? Date.now()),
    }
  }

  async listHostAllowlist(hostname = ''): Promise<HostAllowlistItem[]> {
    const qs = hostname ? `?hostname=${encodeURIComponent(hostname)}` : ''
    const res = await this.apiFetch(`/api/v1/host/allowlist${qs}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.entries) ? data.entries : []
  }

  async addHostAllowlist(input: { hostname: string; kind: 'process' | 'port' | 'process_port'; value: string; note?: string }): Promise<{ ok: boolean; entry?: HostAllowlistItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/host/allowlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
    return await res.json()
  }

  async deleteHostAllowlist(id: string): Promise<{ ok: boolean }> {
    const res = await this.apiFetch(`/api/v1/host/allowlist/${encodeURIComponent(id)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return await res.json()
  }

  async triggerHostProbe(hostname: string): Promise<{ ok: boolean; action?: HostActionItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/host/actions/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostname }),
    })
    return await res.json()
  }

  async triggerHostKill(input: { hostname: string; pid: number; process: string; reason?: string }): Promise<{ ok: boolean; action?: HostActionItem; error?: string }> {
    const res = await this.apiFetch(`/api/v1/host/actions/kill`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
    return await res.json()
  }

  async listHostActions(hostname = '', limit = 30): Promise<HostActionItem[]> {
    const params = new URLSearchParams({ limit: String(limit) })
    if (hostname) params.set('hostname', hostname)
    const res = await this.apiFetch(`/api/v1/host/actions?${params.toString()}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return Array.isArray(data.actions) ? data.actions : []
  }

  async getHostAuditReport(hostname: string): Promise<HostAuditReportItem | null> {
    const res = await this.apiFetch(`/api/v1/host/audit?hostname=${encodeURIComponent(hostname)}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    return data.report ?? null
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
