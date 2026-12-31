import { ref } from 'vue'
import type { IncidentStatus } from '../utils/security'

const STORAGE_KEY = 'matesec.incident_statuses'

function loadStatuses(): Record<string, IncidentStatus> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    return raw ? (JSON.parse(raw) as Record<string, IncidentStatus>) : {}
  } catch {
    return {}
  }
}

const statusMap = ref<Record<string, IncidentStatus>>(
  typeof window !== 'undefined' ? loadStatuses() : {},
)

export function useIncidentStore() {
  function getStatus(id: string): IncidentStatus {
    return statusMap.value[id] ?? 'open'
  }

  function setStatus(id: string, status: IncidentStatus) {
    statusMap.value = { ...statusMap.value, [id]: status }
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(statusMap.value))
    } catch {
      // ignore storage errors
    }
  }

  return {
    statusMap,
    getStatus,
    setStatus,
  }
}
