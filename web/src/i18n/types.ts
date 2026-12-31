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
}
