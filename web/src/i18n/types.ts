export type LocaleCode =
  | 'zh-CN'
  | 'zh-TW'
  | 'en'
  | 'ja'
  | 'ko'
  | 'es'
  | 'fr'
  | 'de'
  | 'pt-BR'
  | 'ru'
  | 'ar'
  | 'hi'

export interface LocaleOption {
  code: LocaleCode
  nativeName: string
  englishName: string
  dir: 'ltr' | 'rtl'
}

export interface Messages {
  // Brand & Navigation
  brandName: string
  brandSubtitle: string
  pageTitle: string
  navOverview: string
  navForensics: string
  navPolicy: string
  sidebarStatusTitle: string
  sidebarBundleLabel: string
  sidebarAgentsLabel: string
  sidebarModeLabel: string
  sidebarTransportLabel: string

  // Top Bar Controls
  viewOverviewTitle: string
  viewForensicsTitle: string
  viewPolicyTitle: string
  simulateAttack: string
  simulating: string
  languageLabel: string
  themeLight: string
  themeDark: string
  themeSystem: string
  themeGroupLabel: string
  refreshNow: string

  // Gateway Topology
  topologyTitle: string
  topologyCaption: string
  topoIngressTitle: string
  topoIngressSub: string
  topoPipelineTitle: string
  topoPipelineSub: string
  topoPipelineLatency: string
  topoPipelineLayers: string
  topoUpstreamTitle: string
  topoUpstreamSub: string
  topoTarpitTitle: string
  topoTarpitSub: string
  topoBlockTitle: string
  topoBlockSub: string
  topoRequestsUnit: string
  topoEventsUnit: string
  topoAvgLatencyLabel: string

  // KPIs
  kpiRequests: string
  kpiTarpitted: string
  kpiBlocked: string
  kpiHoneyLoot: string
  kpiLatency: string
  kpiDlpSub: string
  kpiMcpSub: string
  kpiMaxLatency: string
  kpiAllowedSub: string
  kpiIsolatedSub: string

  // Charts & Threat Intel
  chartDecisionTitle: string
  chartStageTitle: string
  chartSeriesName: string
  chartStageSeriesName: string
  chartEmpty: string
  threatIntelTitle: string
  threatIntelSubtitle: string
  threatIntelEmpty: string
  colFramework: string
  colTechnique: string
  colHits: string
  intelMitre: string
  intelOwasp: string
  exportReport: string

  // Forensics Table & Drawer
  eventsTitle: string
  filterAll: string
  searchEventsPlaceholder: string
  colTime: string
  colAction: string
  colStage: string
  colPathMcp: string
  colSession: string
  colLatency: string
  colMitre: string
  colRules: string
  eventsEmpty: string
  eventsCountSummary: string
  eventDetailTitle: string
  eventDetailClose: string
  detailId: string
  detailMethodPath: string
  detailMcpTool: string
  detailMitre: string
  detailOwasp: string
  detailRules: string
  detailReason: string
  detailTime: string
  detailSession: string
  isolateThisSession: string

  // Policy & Fleet
  policyBundleTitle: string
  policyBundleSubtitle: string
  bundlePlaceholder: string
  hotReload: string
  broadcastReload: string
  verifyingKeyLabel: string
  activeEtagLabel: string
  activeVersionLabel: string
  policyReloadsLabel: string
  bundleHistoryTitle: string
  colBundleId: string
  colVersion: string
  colRulesCount: string
  colEtag: string
  colDigest: string
  colPublishedAt: string
  bundleHistoryEmpty: string
  rulesCount: string

  containmentTitle: string
  containmentSubtitle: string
  isolatePlaceholder: string
  isolateButton: string
  panicLabel: string
  panicEnable: string
  panicDisable: string
  panicDescription: string

  fleetTitle: string
  fleetSubtitle: string
  colAgentId: string
  colHostname: string
  colPlatform: string
  colAgentBundle: string
  colAgentMode: string
  colHeartbeat: string
  fleetEmpty: string
  agentOnline: string
  agentStale: string

  // Actions
  actionAllow: string
  actionWarn: string
  actionTarpit: string
  actionBlock: string
  actionHoneyLoot: string

  // Engine Stages
  stageL0: string
  stageL1: string
  stageL2: string
  stageL3: string
  stageDlp: string
  stageMcp: string
  stagePanic: string
  stageIsolation: string

  // Modes & Transport
  modeActive: string
  modeMonitor: string
  modePanicBlockAll: string
  modePanicPassthrough: string
  modeHubControl: string
  modeLoading: string
  transportTauri: string
  transportHttp: string

  // Feedback
  feedbackReloaded: string
  feedbackBroadcast: string
  feedbackIsolated: string
  feedbackSimulated: string
  feedbackPanicOn: string
  feedbackPanicOff: string
  feedbackFailed: string
  feedbackSyncPaused: string
  dismiss: string
  notAvailable: string

  // Navigation & Groups
  navIncident: string
  navGroupOps: string
  navGroupDefense: string

  // Severity Labels
  sevCritical: string
  sevHigh: string
  sevMedium: string
  sevLow: string
  sevAll: string

  // Status Labels
  statusOpen: string
  statusInvestigating: string
  statusContained: string
  statusResolved: string

  // Overview Command Center
  kpiPostureScore: string
  kpiHighRiskEvents: string
  kpiDivertedTotal: string
  kpiShieldCount: string
  threatActivityTitle: string
  topThreatsTitle: string
  topThreatsUnit: string
  aiCopilotTitle: string
  aiCopilotTag: string
  aiCopilotEmpty: string
  aiCopilotSummary: string
  aiCopilotStep1: string
  aiCopilotStep2: string
  aiCopilotStep3: string
  aiCopilotAction: string
  trendTitle: string
  trendIntercepted: string
  trendAllowed: string
  disposalTitle: string
  nodeStatusTitle: string
  nodeOnlineLabel: string
  nodeOfflineLabel: string
  recentEventsTitle: string
  colSeverity: string
  colRiskScore: string
  colStatus: string
  colActions: string
  btnInvestigate: string

  // Events Split Workspace
  filterActionLabel: string
  filterStageLabel: string
  filterReset: string
  viewDetailsTab: string
  viewContextTab: string
  viewResponseTab: string
  inspectorEmpty: string
  selectedCount: string

  // Incident Investigation Workbench
  incidentBreadcrumbRoot: string
  incidentBreadcrumbDetail: string
  incidentRiskScoreLabel: string
  incidentCorrelatedLabel: string
  incidentSessionsLabel: string
  incidentStatusLabel: string
  tabSummary: string
  tabGraph: string
  tabTimeline: string
  tabEvidence: string
  incidentSummaryTitle: string
  relationshipGraphTitle: string
  graphActorLabel: string
  graphGatewayLabel: string
  graphThreatLabel: string
  graphTargetLabel: string
  graphRuleLabel: string
  graphOutcomeLabel: string
  responsePlaybookTitle: string
  responseRecommended: string
  playbookIsolateSession: string
  playbookSyncRules: string
  playbookExportReport: string
  playbookPanicBlock: string
  priorityHigh: string
  priorityMedium: string
  priorityLow: string
  executePlaybook: string
  playbookExecuted: string
  analystNotesTitle: string
  addNotePlaceholder: string
  addNoteBtn: string
  analystNotesEmpty: string
  eventTimelineTitle: string
  eventTimelineSubtitle: string
  auditTrailTitle: string
  auditCreated: string
  auditEnriched: string
  auditPolicyMatched: string
  auditActionApplied: string
  incidentEmptyTitle: string
  incidentEmptyAction: string

  // Round 1-4 Polish: Command Palette, Batch Ops, Collapsible Nav
  cmdPaletteHint: string
  cmdPalettePlaceholder: string
  cmdGroupViews: string
  cmdGroupEvents: string
  cmdGroupActions: string
  cmdNoResults: string
  batchIsolate: string
  batchExportJson: string
  copiedSuccess: string
  sidebarCollapse: string
  sidebarExpand: string
  toggleThemeAction: string

  // AI Agent Studio (Experts, Models & Providers, Harness)
  navAgents: string
  agentsViewTitle: string
  tabExpertsTeams: string
  tabModelsProviders: string
  tabAgentHarness: string
  expertsSectionTitle: string
  expertsCreateBtn: string
  expertsEditTitle: string
  expertsCreateTitle: string
  expertsBuiltinTag: string
  expertsCustomTag: string
  expertsCloneBtn: string
  expertsDeleteBtn: string
  expertsEditBtn: string
  expertsIdLabel: string
  expertsNameLabel: string
  expertsRoleLabel: string
  expertsDescLabel: string
  expertsModelLabel: string
  expertsEffortLabel: string
  expertsPromptLabel: string
  expertsDefenseModeLabel: string
  expertsHitlLabel: string
  expertsDlpLabel: string
  expertsSkillsLabel: string
  expertsTempLabel: string
  expertsMaxItersLabel: string
  expertsRunLimitLabel: string
  expertsSaveBtn: string
  expertsCancelBtn: string
  expertsSavedMsg: string
  expertsClonedMsg: string
  expertsDeletedMsg: string
  teamsSectionTitle: string
  teamsCreateBtn: string
  teamsRunBtn: string
  teamsLeadLabel: string
  teamsMembersLabel: string
  teamsStrategyLabel: string
  teamsSavedMsg: string
  teamsRunOkMsg: string
  poolSectionTitle: string
  poolPrimaryLabel: string
  poolFastLabel: string
  poolEmbeddingLabel: string
  poolFallbackLabel: string
  poolSaveBtn: string
  poolSavedMsg: string
  providersSectionTitle: string
  presetsSectionTitle: string
  providerAddPresetBtn: string
  providerProbeBtn: string
  providerConfigBtn: string
  providerBaseUrlLabel: string
  providerNameLabel: string
  providerApiKeyLabel: string
  providerApiKeyKeepHint: string
  providerTimeoutLabel: string
  providerProtocolLabel: string
  providerModelsLabel: string
  providerAddModelBtn: string
  providerSavedMsg: string
  providerDeletedMsg: string
  healthHealthy: string
  healthOffline: string
  healthDegraded: string
  healthUnknown: string
  harnessLimitsTitle: string
  harnessCompactionTitle: string
  harnessGuardsTitle: string
  harnessDryRunTitle: string
  harnessHitlModeLabel: string
  harnessSandboxModeLabel: string
  harnessMaxInputTokensLabel: string
  harnessTopPLabel: string
  harnessMaxTokensLabel: string
  harnessLoopGuardLabel: string
  harnessModelRetryLabel: string
  harnessToolRetryLabel: string
  harnessCompactionEnableLabel: string
  harnessCompactionRatioLabel: string
  harnessKeepTurnsLabel: string
  harnessAutoSummarizeLabel: string
  harnessSaveBtn: string
  harnessSavedMsg: string
  harnessResetGuardsBtn: string
  harnessAddRuleBtn: string
  harnessRulePatternLabel: string
  harnessRuleActionLabel: string
  harnessDryRunToolLabel: string
  harnessDryRunCmdLabel: string
  harnessDryRunRepeatsLabel: string
  harnessDryRunTokensLabel: string
  harnessDryRunRunBtn: string
  harnessTracesTitle: string
  harnessOutcomeAllowed: string
  harnessOutcomeConfirm: string
  harnessOutcomeBlocked: string
  harnessOutcomeLoopBroken: string

  // Real-Time MCP + Security SLMs & Global/CN Vendor Connectors
  tabMcpSlm: string
  tabVendorEcosystem: string
  slmSectionTitle: string
  slmActiveBadge: string
  slmUseActiveBtn: string
  slmActivatedMsg: string
  slmLatencyLabel: string
  mcpServersTitle: string
  mcpAddServerBtn: string
  mcpTransportLabel: string
  mcpDefenseActionLabel: string
  mcpGuardPoisonLabel: string
  mcpGuardRugPullLabel: string
  mcpInspectedLabel: string
  mcpBlockedLabel: string
  mcpServerSavedMsg: string
  mcpServerDeletedMsg: string
  mcpPlaygroundTitle: string
  mcpPresetPoison: string
  mcpPresetPi: string
  mcpPresetExfil: string
  mcpPresetBenign: string
  mcpPayloadLabel: string
  mcpRunInspectBtn: string
  mcpAssignedExpertLabel: string
  mcpFanoutLabel: string
  mcpLogsTitle: string
  vendorsConnectedTitle: string
  vendorsMarketplaceTitle: string
  vendorsRegionAll: string
  vendorsRegionCn: string
  vendorsRegionGlobal: string
  vendorsRegionOss: string
  vendorsSearchPlaceholder: string
  vendorsConnectBtn: string
  vendorsFormatLabel: string
  vendorsTokenLabel: string
  vendorsAutoDispatchLabel: string
  vendorsDispatchTestBtn: string
  vendorsDispatchOkMsg: string
  vendorsSavedMsg: string
  vendorsDeletedMsg: string
  vendorsMcpReadyTag: string

  // Expanded LLM Provider Gallery (CN Direct / Global / Local + Discovery)
  providerRegionAll: string
  providerRegionCn: string
  providerRegionGlobal: string
  providerRegionLocal: string
  providerSearchPlaceholder: string
  providerDocsLink: string
  providerFetchModelsBtn: string
  providerFetchSuccessMsg: string
  providerFetchFailMsg: string
  providerKeyPrefixHint: string
  providerTagReasoning: string
  providerTagEmbedding: string
  providerTagNoKey: string
  providerModelsCount: string

  // Scenario-driven UX Optimization
  providerIdLabel: string
  providerConnectedTag: string
  providerManageBtn: string
  providerActivePrimaryBadge: string
  providerActiveFastBadge: string
  providerActiveFallbackBadge: string
  providerQuickSetupTitle: string
  providerAutoSetPrimary: string
  providerAutoSetFast: string
  providerKeepOfflineFallback: string
  providerSaveAndTestBtn: string
  providerOnboardGuide: string
  providerKeyPrefixOk: string
  providerRoutingSummary: string
  scenarioSectionTitle: string
  scenarioClearFilter: string
  scenarioIntranetTitle: string
  scenarioIntranetDesc: string
  scenarioCnValueTitle: string
  scenarioCnValueDesc: string
  scenarioCnEnterpriseTitle: string
  scenarioCnEnterpriseDesc: string
  scenarioMultiModelTitle: string
  scenarioMultiModelDesc: string
  aiCopilotEngineLabel: string
  aiCopilotSwitchModelBtn: string

  // Dual-region station switcher & SLM region tabs
  providerEndpointRegionLabel: string
  providerEndpointCn: string
  providerEndpointIntl: string
  providerEndpointHint: string
  providerDualRegionTag: string
  providerCapAll: string
  slmRegionAll: string
  slmRegionCn: string
  slmRegionGlobal: string
}
