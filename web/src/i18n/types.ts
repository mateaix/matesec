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
  appTitle: string
  pageTitle: string
  subtitleTransport: string
  subtitleBundle: string
  subtitleMode: string
  bundlePlaceholder: string
  hotReload: string
  panicEnable: string
  panicDisable: string
  themeLight: string
  themeDark: string
  themeSystem: string
  languageLabel: string
  kpiRequests: string
  kpiTarpitted: string
  kpiBlocked: string
  kpiHoneyLoot: string
  kpiDlp: string
  kpiMcpGuard: string
  kpiLatency: string
  kpiMaxLatency: string
  chartTitle: string
  chartSeriesName: string
  threatIntelTitle: string
  threatIntelEmpty: string
  exportReport: string
  isolatePlaceholder: string
  isolateButton: string
  simulateAttack: string
  opsPanelTitle: string
  connectedAgents: string
  broadcastReload: string
  bundleHistoryTitle: string
  rulesCount: string
  chartEmpty: string
  filterAll: string
  searchEventsPlaceholder: string
  eventDetailTitle: string
  isolateThisSession: string
  actionAllow: string
  actionWarn: string
  actionTarpit: string
  actionBlock: string
  actionHoneyLoot: string
  eventsTitle: string
  colAction: string
  colStage: string
  colPathMcp: string
  colSession: string
  colLatency: string
  colMitre: string
  colRules: string
  eventsEmpty: string
  feedbackReloaded: string
  feedbackFailed: string
  feedbackSyncPaused: string
  modeActive: string
  modeMonitor: string
  modePanicBlockAll: string
  modePanicPassthrough: string
  modeHubControl: string
  modeLoading: string
  transportTauri: string
  transportHttp: string
}
