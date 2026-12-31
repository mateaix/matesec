<script setup lang="ts">
import PolicyReloadCard from '../components/policy/PolicyReloadCard.vue'
import ContainmentCard from '../components/policy/ContainmentCard.vue'
import BundleHistoryCard from '../components/policy/BundleHistoryCard.vue'
import FleetNodesCard from '../components/policy/FleetNodesCard.vue'
import type { AgentNodeItem, BundleHistoryItem, NodeStatus } from '../transport/adapter'

defineProps<{
  status: NodeStatus
  bundleHistory: BundleHistoryItem[]
  agents: AgentNodeItem[]
}>()

const emit = defineEmits<{
  reload: [path: string]
  broadcast: []
  isolate: [sessionId: string]
  togglePanic: []
}>()
</script>

<template>
  <div class="space-y-6">
    <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <PolicyReloadCard
        :status="status"
        @reload="(p) => emit('reload', p)"
        @broadcast="emit('broadcast')"
      />
      <ContainmentCard
        :status="status"
        @isolate="(sid) => emit('isolate', sid)"
        @toggle-panic="emit('togglePanic')"
      />
    </section>

    <BundleHistoryCard :history="bundleHistory" />
    <FleetNodesCard :agents="agents" />
  </div>
</template>
