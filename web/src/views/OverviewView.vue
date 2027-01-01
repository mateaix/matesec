<script setup lang="ts">
import KpiMetricGrid from '../components/overview/KpiMetricGrid.vue'
import QuickDeployCard from '../components/overview/QuickDeployCard.vue'
import GatewaySituationCard from '../components/overview/GatewaySituationCard.vue'
import TopThreatsDonutCard from '../components/overview/TopThreatsDonutCard.vue'
import AiCopilotCard from '../components/overview/AiCopilotCard.vue'
import OverviewAnalyticsRow from '../components/overview/OverviewAnalyticsRow.vue'
import RecentEventsCard from '../components/overview/RecentEventsCard.vue'
import type { ConsoleView } from '../components/layout/sidebar/types'
import type { NodeStatus, SecurityEvent, ThreatIntelSummary } from '../transport/adapter'

defineProps<{
  status: NodeStatus
  events: SecurityEvent[]
  intel: ThreatIntelSummary
  activeModelLabel?: string
}>()

const emit = defineEmits<{
  investigate: [event: SecurityEvent]
  navigate: [view: ConsoleView]
  switchModel: []
}>()
</script>

<template>
  <div class="space-y-4">
    <KpiMetricGrid :status="status" :events="events" @navigate="(v) => emit('navigate', v)" />

    <QuickDeployCard @navigate="(v) => emit('navigate', v)" />

    <section class="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
      <div class="xl:col-span-8">
        <GatewaySituationCard :status="status" :events="events" class="h-full" />
      </div>
      <div class="xl:col-span-4 flex flex-col gap-4">
        <TopThreatsDonutCard :intel="intel" />
        <AiCopilotCard
          :events="events"
          :active-model-label="activeModelLabel"
          @investigate="(ev) => emit('investigate', ev)"
          @switch-model="emit('switchModel')"
          class="flex-1"
        />
      </div>
    </section>

    <OverviewAnalyticsRow :status="status" :events="events" />
    <RecentEventsCard :events="events" @investigate="(ev) => emit('investigate', ev)" />
  </div>
</template>
