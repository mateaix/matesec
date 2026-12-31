import { computed, ref, watch } from 'vue'

export type ThemePreference = 'light' | 'dark' | 'system'
export type ResolvedTheme = 'light' | 'dark'

const STORAGE_KEY = 'matesec.theme'

function readInitialPreference(): ThemePreference {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY)
    if (saved === 'light' || saved === 'dark' || saved === 'system') {
      return saved
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  return 'system'
}

const mediaQuery =
  typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-color-scheme: dark)')
    : null

const systemIsDark = ref<boolean>(mediaQuery ? mediaQuery.matches : true)
const theme = ref<ThemePreference>(typeof window !== 'undefined' ? readInitialPreference() : 'system')

let initialized = false

function applyTheme(resolved: ResolvedTheme) {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.classList.toggle('dark', resolved === 'dark')
  root.style.colorScheme = resolved
}

export function useTheme() {
  const resolvedTheme = computed<ResolvedTheme>(() => {
    if (theme.value === 'system') {
      return systemIsDark.value ? 'dark' : 'light'
    }
    return theme.value
  })

  if (!initialized && typeof window !== 'undefined') {
    initialized = true
    applyTheme(resolvedTheme.value)

    if (mediaQuery) {
      const onChange = (e: MediaQueryListEvent) => {
        systemIsDark.value = e.matches
      }
      if (typeof mediaQuery.addEventListener === 'function') {
        mediaQuery.addEventListener('change', onChange)
      } else if (typeof mediaQuery.addListener === 'function') {
        mediaQuery.addListener(onChange)
      }
    }

    watch(
      theme,
      (pref) => {
        try {
          window.localStorage.setItem(STORAGE_KEY, pref)
        } catch {
          // Ignore storage write errors.
        }
      },
      { immediate: false },
    )

    watch(
      resolvedTheme,
      (resolved) => {
        applyTheme(resolved)
      },
      { immediate: true },
    )
  }

  function setTheme(pref: ThemePreference) {
    theme.value = pref
  }

  function toggleTheme() {
    theme.value = resolvedTheme.value === 'dark' ? 'light' : 'dark'
  }

  return {
    theme,
    resolvedTheme,
    setTheme,
    toggleTheme,
  }
}
