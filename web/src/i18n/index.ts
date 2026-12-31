import { computed, ref, watch } from 'vue'
import { LOCALE_OPTIONS, MESSAGES } from './locales'
import type { LocaleCode, Messages } from './types'

export type { LocaleCode, LocaleOption, Messages } from './types'
export { LOCALE_OPTIONS } from './locales'

const STORAGE_KEY = 'matesec.locale'
const VALID_CODES = new Set<string>(LOCALE_OPTIONS.map((o) => o.code))

function matchNavigatorLocale(tag: string): LocaleCode | null {
  const lower = tag.trim().toLowerCase()
  if (!lower) return null
  if (lower.startsWith('zh')) {
    if (lower.includes('tw') || lower.includes('hk') || lower.includes('mo') || lower.includes('hant')) {
      return 'zh-TW'
    }
    return 'zh-CN'
  }
  if (lower.startsWith('pt')) return 'pt-BR'
  const prefix = lower.split('-')[0]
  if (VALID_CODES.has(prefix)) {
    return prefix as LocaleCode
  }
  return null
}

function detectInitialLocale(): LocaleCode {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY)
    if (saved && VALID_CODES.has(saved)) {
      return saved as LocaleCode
    }
  } catch {
    // Ignore storage read errors.
  }

  if (typeof navigator !== 'undefined') {
    const candidates = Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : [navigator.language]
    for (const candidate of candidates) {
      const matched = matchNavigatorLocale(candidate)
      if (matched) return matched
    }
  }
  return 'zh-CN'
}

const locale = ref<LocaleCode>(typeof window !== 'undefined' ? detectInitialLocale() : 'zh-CN')
let initialized = false

function applyLocaleMeta(code: LocaleCode) {
  if (typeof document === 'undefined') return
  const meta = LOCALE_OPTIONS.find((o) => o.code === code)
  const root = document.documentElement
  root.lang = code
  root.dir = meta?.dir ?? 'ltr'
  document.title = MESSAGES[code].pageTitle
}

export function useI18n() {
  const currentOption = computed(() => {
    return LOCALE_OPTIONS.find((o) => o.code === locale.value) ?? LOCALE_OPTIONS[0]
  })
  const isRtl = computed(() => currentOption.value.dir === 'rtl')

  if (!initialized && typeof window !== 'undefined') {
    initialized = true
    watch(
      locale,
      (code) => {
        try {
          window.localStorage.setItem(STORAGE_KEY, code)
        } catch {
          // Ignore storage write errors.
        }
        applyLocaleMeta(code)
      },
      { immediate: true },
    )
  }

  function setLocale(code: LocaleCode) {
    if (VALID_CODES.has(code)) {
      locale.value = code
    }
  }

  function t(key: keyof Messages, params?: Record<string, string | number>): string {
    const dict = MESSAGES[locale.value] ?? MESSAGES.en
    let text = dict[key] ?? MESSAGES.en[key] ?? String(key)
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        text = text.replaceAll(`{${k}}`, String(v))
      }
    }
    return text
  }

  function formatNumber(value: number): string {
    try {
      return new Intl.NumberFormat(locale.value).format(value)
    } catch {
      return String(value)
    }
  }

  function formatTime(timeMs: number, withDate = false): string {
    if (!timeMs) return t('notAvailable')
    try {
      return new Intl.DateTimeFormat(locale.value, {
        ...(withDate ? { month: 'short', day: 'numeric' } : {}),
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      }).format(new Date(timeMs))
    } catch {
      return new Date(timeMs).toISOString()
    }
  }

  function localizeAction(action: string): string {
    switch (action.toLowerCase()) {
      case 'allow':
        return t('actionAllow')
      case 'warn':
        return t('actionWarn')
      case 'tarpit':
        return t('actionTarpit')
      case 'block':
        return t('actionBlock')
      case 'honey_loot':
      case 'honeyloot':
        return t('actionHoneyLoot')
      default:
        return action
    }
  }

  function localizeStage(stage: string): string {
    const s = stage.toLowerCase()
    if (s.includes('l0')) return t('stageL0')
    if (s.includes('l1')) return t('stageL1')
    if (s.includes('l2')) return t('stageL2')
    if (s.includes('l3')) return t('stageL3')
    if (s.includes('dlp')) return t('stageDlp')
    if (s.includes('mcp')) return t('stageMcp')
    if (s.includes('panic')) return t('stagePanic')
    if (s.includes('isolat')) return t('stageIsolation')
    return stage
  }

  return {
    locale,
    setLocale,
    localeOptions: LOCALE_OPTIONS,
    isRtl,
    t,
    formatNumber,
    formatTime,
    localizeAction,
    localizeStage,
  }
}
