<script setup lang="ts">
import { computed, ref } from 'vue'
import IncidentHeroHeader from '../components/incident/IncidentHeroHeader.vue'
import IncidentSummaryCard from '../components/incident/IncidentSummaryCard.vue'
import AttackRelationshipGraph from '../components/incident/AttackRelationshipGraph.vue'
import ResponsePlaybookCard from '../components/incident/ResponsePlaybookCard.vue'
import AnalystNotesCard from '../components/incident/AnalystNotesCard.vue'
import EventTimelineCard from '../components/incident/EventTimelineCard.vue'
import AuditTrailCard from '../components/incident/AuditTrailCard.vue'
import SectionPanel from '../components/common/SectionPanel.vue'
import { useI18n } from '../i18n'
import { useIncidentStore } from '../composables/useIncidentStore'
import { computeEventRiskScore, type IncidentStatus } from '../utils/security'
import type { SecurityEvent } from '../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
  selectedEvent: SecurityEvent | null
}>()

const emit = defineEmits<{
  back: []
  simulate: []
  executePlaybook: [actions: string[], event: SecurityEvent]
  rapidRespond: [event: SecurityEvent]
}>()

const { t } = useI18n()
const { getStatus, setStatus } = useIncidentStore()

const activeTab = ref<'summary' | 'graph' | 'timeline' | 'evidence'>('summary')
const auditExtras = ref<{ timeMs: number; message: string }[]>([])

const currentEvent = computed<SecurityEvent | null>(() => {
  if (props.selectedEvent) return props.selectedEvent
  if (!props.events.length) return null
  return [...props.events].sort((a, b) => computeEventRiskScore(b) - computeEventRiskScore(a))[0]
})

const incidentStatus = computed<IncidentStatus>({
  get: () => (currentEvent.value ? getStatus(currentEvent.value.id) : 'open'),
  set: (val) => {
    if (currentEvent.value) setStatus(currentEvent.value.id, val)
  },
})

const correlatedEvents = computed(() => {
  if (!currentEvent.value) return []
  const sameSession = props.events.filter((ev) => ev.sessionId === currentEvent.value?.sessionId)
  return sameSession.length >= 2 ? sameSession : props.events.slice(0, 6)
})

const uniqueSessions = computed(() => new Set(correlatedEvents.value.map((e) => e.sessionId)).size)

function handleExecute(actions: string[]) {
  if (!currentEvent.value) return
  auditExtras.value.push({
    timeMs: Date.now(),
    message: t('playbookExecuted', { count: actions.length }),
  })
  if (actions.includes('isolate') || actions.includes('panic')) {
    incidentStatus.value = 'contained'
  }
  emit('executePlaybook', actions, currentEvent.value)
}
</script>

<template>
  <div v-if="currentEvent" class="space-y-4">
    <IncidentHeroHeader
      v-model:status="incidentStatus"
      v-model:tab="activeTab"
      :event="currentEvent"
      :correlated-count="correlatedEvents.length"
      :session-count="uniqueSessions"
      @back="emit('back')"
    />

    <template v-if="activeTab === 'summary'">
      <section class="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div class="xl:col-span-3 min-w-0">
          <IncidentSummaryCard :event="currentEvent" />
        </div>
        <div class="xl:col-span-6 min-w-0">
          <AttackRelationshipGraph :event="currentEvent" />
        </div>
        <div class="xl:col-span-3 min-w-0 space-y-4">
          <el-button
            type="danger"
            plain
            class="w-full"
            @click="emit('rapidRespond', currentEvent)"
          >
            {{ t('runtimeQuickRespondBtn') }}
          </el-button>
          <ResponsePlaybookCard @execute="handleExecute" />
        </div>
      </section>

      <section class="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div class="xl:col-span-8 min-w-0">
          <EventTimelineCard :events="correlatedEvents" />
        </div>
        <div class="xl:col-span-4 min-w-0 space-y-4">
          <AnalystNotesCard :incident-id="currentEvent.id" />
          <AuditTrailCard :event="currentEvent" :extra-logs="auditExtras" />
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'graph'">
      <AttackRelationshipGraph :event="currentEvent" />
    </template>

    <template v-else-if="activeTab === 'timeline'">
      <EventTimelineCard :events="correlatedEvents" />
    </template>

    <template v-else>
      <section class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <IncidentSummaryCard :event="currentEvent" />
        <SectionPanel :title="t('detailRules')" padded>
          <div class="flex flex-wrap gap-2">
            <el-tag
              v-for="rule in currentEvent.matchedRules"
              :key="rule"
              effect="plain"
              type="warning"
              class="font-mono-tech"
            >
              {{ rule }}
            </el-tag>
            <span v-if="!currentEvent.matchedRules.length" class="text-[12.5px]" style="color: var(--text-muted)">
              {{ t('notAvailable') }}
            </span>
          </div>
        </SectionPanel>
      </section>
    </template>
  </div>

  <el-card v-else shadow="never" class="soc-card py-12">
    <el-empty :description="t('incidentEmptyTitle')">
      <el-button type="primary" size="small" @click="emit('simulate')">
        {{ t('incidentEmptyAction') }}
      </el-button>
    </el-empty>
  </el-card>
</template>
