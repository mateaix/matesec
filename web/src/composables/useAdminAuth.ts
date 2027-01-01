import { ref } from 'vue'

const STORAGE_KEY = 'matesec.admin_token'

function readStoredToken(): string {
  try {
    return sessionStorage.getItem(STORAGE_KEY) ?? ''
  } catch {
    return ''
  }
}

export const adminToken = ref<string>(readStoredToken())
export const authRequired = ref<boolean>(false)
export const authenticated = ref<boolean>(true)
export const authDialogOpen = ref<boolean>(false)
export const authError = ref<boolean>(false)

export function getAdminToken(): string {
  return adminToken.value.trim()
}

export function setAdminToken(token: string) {
  const clean = token.trim()
  adminToken.value = clean
  authError.value = false
  try {
    if (clean) sessionStorage.setItem(STORAGE_KEY, clean)
    else sessionStorage.removeItem(STORAGE_KEY)
  } catch {
    // ignore storage errors
  }
}

export function clearAdminToken() {
  setAdminToken('')
  if (authRequired.value) {
    authenticated.value = false
  }
}

export function openAuthDialog(showError = false) {
  authError.value = showError
  authDialogOpen.value = true
}

export async function checkAuthStatus(baseUrl = ''): Promise<void> {
  try {
    const headers: Record<string, string> = {}
    const tok = getAdminToken()
    if (tok) headers.Authorization = `Bearer ${tok}`
    const res = await fetch(`${baseUrl}/api/v1/auth/status`, { headers })
    if (!res.ok) return
    const data = await res.json()
    authRequired.value = Boolean(data.auth_required)
    authenticated.value = Boolean(data.authenticated)
  } catch {
    // ignore transient network failure
  }
}

export function useAdminAuth() {
  return {
    adminToken,
    authRequired,
    authenticated,
    authDialogOpen,
    authError,
    getAdminToken,
    setAdminToken,
    clearAdminToken,
    openAuthDialog,
    checkAuthStatus,
  }
}
