import type { ConsoleView } from '../components/layout/sidebar/types'

export type StudioTab = 'experts' | 'models' | 'harness' | 'killchain' | 'mcp-slm' | 'vendors'

const VALID_STUDIO_TABS: readonly StudioTab[] = [
  'experts',
  'models',
  'harness',
  'killchain',
  'mcp-slm',
  'vendors',
]

export interface ParsedRoute {
  view: ConsoleView
  agentTab: StudioTab
  incidentId: string | null
}

function isStudioTab(v: string): v is StudioTab {
  return (VALID_STUDIO_TABS as readonly string[]).includes(v)
}

export function parsePathname(pathname: string): ParsedRoute {
  const clean = (pathname || '/').replace(/\/+$/, '') || '/'
  const parts = clean.split('/').filter(Boolean)

  if (parts.length === 0 || parts[0] === 'overview') {
    return { view: 'overview', agentTab: 'experts', incidentId: null }
  }
  if (parts[0] === 'host') {
    return { view: 'host', agentTab: 'experts', incidentId: null }
  }
  if (parts[0] === 'events') {
    return { view: 'events', agentTab: 'experts', incidentId: null }
  }
  if (parts[0] === 'incidents' || parts[0] === 'incident') {
    const rawId = parts[1] ? decodeURIComponent(parts[1]) : null
    return { view: 'incident', agentTab: 'experts', incidentId: rawId }
  }
  if (parts[0] === 'agents') {
    const tab = parts[1] && isStudioTab(parts[1]) ? parts[1] : 'experts'
    return { view: 'agents', agentTab: tab, incidentId: null }
  }
  if (parts[0] === 'policies' || parts[0] === 'policy') {
    return { view: 'policy', agentTab: 'experts', incidentId: null }
  }
  return { view: 'overview', agentTab: 'experts', incidentId: null }
}

export function buildPathname(route: ParsedRoute): string {
  if (route.view === 'overview') return '/overview'
  if (route.view === 'host') return '/host'
  if (route.view === 'events') return '/events'
  if (route.view === 'incident') {
    return route.incidentId
      ? `/incidents/${encodeURIComponent(route.incidentId)}`
      : '/incidents'
  }
  if (route.view === 'agents') return `/agents/${route.agentTab}`
  return '/policies'
}

export function syncUrl(route: ParsedRoute, replace = false): void {
  if (typeof window === 'undefined' || !window.history) return
  if (window.location.protocol !== 'http:' && window.location.protocol !== 'https:') return
  const target = buildPathname(route)
  if (window.location.pathname === target) return
  if (replace) {
    window.history.replaceState(null, '', target)
  } else {
    window.history.pushState(null, '', target)
  }
}
