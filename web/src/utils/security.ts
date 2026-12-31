import type { NodeStatus, SecurityEvent } from '../transport/adapter'

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low'

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved'

export function computeEventSeverity(ev: SecurityEvent): SeverityLevel {
  if (ev.honeyLoot || ev.severityId >= 5) return 'critical'
  if (ev.action === 'block' || ev.severityId === 4) return 'high'
  if (ev.action === 'tarpit' || ev.action === 'warn' || ev.severityId === 3 || ev.severityId === 2) {
    return 'medium'
  }
  return 'low'
}

export function computeEventRiskScore(ev: SecurityEvent): number {
  let score = 12
  if (ev.action === 'warn') score = 46
  if (ev.action === 'tarpit') score = 72
  if (ev.action === 'block') score = 86
  if (ev.honeyLoot) score = Math.max(score, 94)
  score += Math.min(ev.matchedRules.length * 4, 10)
  if (ev.sessionIsolated) score += 3
  return Math.min(99, Math.max(5, score))
}

export function computeSecurityPostureScore(status: NodeStatus): number {
  if (status.panicEnabled) return 100
  if (status.requestsTotal === 0) return 96
  const blocked = status.blockedTotal + status.tarpittedTotal + status.honeyLootHits
  const containmentRatio = blocked / Math.max(1, status.requestsTotal)
  return Math.max(72, Math.min(99, Math.round(92 + containmentRatio * 7)))
}

export function countBySeverity(events: SecurityEvent[]): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  }
  for (const ev of events) {
    counts[computeEventSeverity(ev)] += 1
  }
  return counts
}

export function buildTrendSeries(events: SecurityEvent[]): {
  labels: string[]
  intercepted: number[]
  allowed: number[]
} {
  if (events.length === 0) {
    return { labels: [], intercepted: [], allowed: [] }
  }
  const sorted = [...events].sort((a, b) => a.timeMs - b.timeMs)
  const bucketCount = Math.min(7, Math.max(4, Math.ceil(sorted.length / 4)))
  const minT = sorted[0].timeMs
  const maxT = sorted[sorted.length - 1].timeMs
  const span = Math.max(1, maxT - minT)

  const labels: string[] = []
  const intercepted = Array<number>(bucketCount).fill(0)
  const allowed = Array<number>(bucketCount).fill(0)

  for (let i = 0; i < bucketCount; i++) {
    const t = minT + (span * i) / Math.max(1, bucketCount - 1)
    const d = new Date(t)
    const hh = String(d.getHours()).padStart(2, '0')
    const mm = String(d.getMinutes()).padStart(2, '0')
    labels.push(`${hh}:${mm}`)
  }

  for (const ev of sorted) {
    const idx = Math.min(
      bucketCount - 1,
      Math.floor(((ev.timeMs - minT) / span) * (bucketCount - 1)),
    )
    if (ev.action === 'allow') allowed[idx] += 1
    else intercepted[idx] += 1
  }

  return { labels, intercepted, allowed }
}
