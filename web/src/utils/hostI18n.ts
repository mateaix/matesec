import type { Messages } from '../i18n'

type Translator = (key: keyof Messages, params?: Record<string, string | number>) => string

export function localizeListenerNote(raw: string, t: Translator): string {
  const s = (raw || '').trim()
  switch (s) {
    case 'MateSec guarded': return t('hostNoteGuarded')
    case 'Trusted baseline': return t('hostNoteTrusted')
    case 'macOS system service': return t('hostNoteOsService')
    case 'Exposed to LAN/network': return t('hostNoteExposedLan')
    case 'Loopback only': return t('hostNoteLoopback')
    case 'Ollama local LLM API': return t('hostNoteOllamaApi')
    case 'Redis port': return t('hostNoteRedis')
    case 'PostgreSQL port': return t('hostNotePostgres')
    case 'MySQL port': return t('hostNoteMysql')
    case 'MongoDB port': return t('hostNoteMongodb')
    case 'Elasticsearch port': return t('hostNoteElastic')
    case 'Unencrypted Docker API': return t('hostNoteDocker')
    case 'VNC remote desktop': return t('hostNoteVnc')
    default: return s
  }
}

export function localizeConnReason(raw: string, t: Translator): string {
  const s = (raw || '').trim()
  if (s === 'Routed via MateSec proxy') return t('hostReasonViaProxy')
  if (s === 'Trusted baseline') return t('hostNoteTrusted')
  if (s === 'High outbound peer fan-out') return t('hostReasonHighFanout')
  if (s === 'Normal') return t('hostReasonNormal')
  if (s === 'Cloud metadata SSRF target') return t('hostReasonMetadataSsrf')

  const mBypass = s.match(/^Bypassing egress proxy :(\d+)$/)
  if (mBypass) return t('hostReasonBypassEgress', { port: mBypass[1] })

  const mClear = s.match(/^Cleartext HTTP :80 bypassing :(\d+)$/)
  if (mClear) return t('hostReasonCleartextHttp', { port: mClear[1] })

  const mInbound = s.match(/^Direct inbound on unprotected port (\d+)$/)
  if (mInbound) return t('hostReasonDirectInbound', { port: mInbound[1] })

  const mC2 = s.match(/^Suspicious C2\/reverse-shell port (\d+)$/)
  if (mC2) return t('hostReasonSuspiciousPort', { port: mC2[1] })

  return s
}
