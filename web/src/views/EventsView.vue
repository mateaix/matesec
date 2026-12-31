<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import EventSeverityStrip from '../components/events/EventSeverityStrip.vue'
import EventFilterBar from '../components/events/EventFilterBar.vue'
import EventsTableCard from '../components/events/EventsTableCard.vue'
import EventInspectorPanel from '../components/events/EventInspectorPanel.vue'
import { computeEventSeverity, type SeverityLevel } from '../utils/security'
import type { SecurityEvent } from '../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
}>()

const emit = defineEmits<{
  investigate: [event: SecurityEvent]
  isolate: [sessionId: string]
  batchIsolate: [sessionIds: string[]]
}>()

const severity = ref<'all' | SeverityLevel>('all')
const action = ref('all')
const stage = ref('all')
const query = ref('')
const selected = ref<SecurityEvent | null>(null)

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  return props.events.filter((ev) => {
    if (severity.value !== 'all' && computeEventSeverity(ev) !== severity.value) return false
    if (action.value !== 'all' && ev.action !== action.value) return false
    if (stage.value !== 'all' && !ev.stage.toLowerCase().includes(stage.value)) return false
    if (!q) return true
    return (
      ev.path.toLowerCase().includes(q) ||
      ev.sessionId.toLowerCase().includes(q) ||
      (ev.mcpTool ?? '').toLowerCase().includes(q) ||
      (ev.mitreTechnique ?? '').toLowerCase().includes(q) ||
      (ev.owaspLlm ?? '').toLowerCase().includes(q) ||
      ev.matchedRules.some((r) => r.toLowerCase().includes(q))
    )
  })
})

watch(
  filtered,
  (list) => {
    if (!selected.value && list.length) {
      selected.value = list[0]
    }
  },
  { immediate: true },
)

function resetFilters() {
  severity.value = 'all'
  action.value = 'all'
  stage.value = 'all'
  query.value = ''
}
</script>

<template>
  <div class="space-y-4">
    <EventSeverityStrip v-model="severity" :events="events" />

    <EventFilterBar
      v-model:action="action"
      v-model:stage="stage"
      v-model:query="query"
      @reset="resetFilters"
    />

    <section class="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
      <div class="xl:col-span-8 min-w-0">
        <EventsTableCard
          :events="filtered"
          :selected-id="selected?.id"
          @select="(ev) => (selected = ev)"
          @batch-isolate="(sids) => emit('batchIsolate', sids)"
        />
      </div>
      <div class="xl:col-span-4 min-w-0">
        <EventInspectorPanel
          :event="selected"
          @investigate="(ev) => emit('investigate', ev)"
          @isolate="(sid) => emit('isolate', sid)"
        />
      </div>
    </section>
  </div>
</template>
