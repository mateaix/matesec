<script setup lang="ts">
import GatewayTopology from '../components/overview/GatewayTopology.vue'
import KpiStrip from '../components/overview/KpiStrip.vue'
import DefenseCharts from '../components/overview/DefenseCharts.vue'
import ThreatIntelCard from '../components/overview/ThreatIntelCard.vue'
import type { NodeStatus, SecurityEvent, ThreatIntelSummary } from '../transport/adapter'

defineProps<{
  status: NodeStatus
  events: SecurityEvent[]
  intel: ThreatIntelSummary
}>()
</script>

<template>
  <div class="space-y-6">
    <GatewayTopology :status="status" />
    <KpiStrip :status="status" />
    <DefenseCharts :status="status" :events="events" />
    <ThreatIntelCard :intel="intel" />
  </div>
</template>
