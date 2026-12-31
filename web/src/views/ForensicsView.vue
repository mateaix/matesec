<script setup lang="ts">
import { ref } from 'vue'
import EventsTableCard from '../components/forensics/EventsTableCard.vue'
import EventDetailDrawer from '../components/forensics/EventDetailDrawer.vue'
import type { SecurityEvent } from '../transport/adapter'

defineProps<{
  events: SecurityEvent[]
}>()

const emit = defineEmits<{
  isolate: [sessionId: string]
}>()

const selectedEvent = ref<SecurityEvent | null>(null)
const drawerOpen = ref(false)

function openDetail(ev: SecurityEvent) {
  selectedEvent.value = ev
  drawerOpen.value = true
}
</script>

<template>
  <div>
    <EventsTableCard :events="events" @select="openDetail" />
    <EventDetailDrawer
      v-model="drawerOpen"
      :event="selectedEvent"
      @isolate="(sid) => emit('isolate', sid)"
    />
  </div>
</template>
