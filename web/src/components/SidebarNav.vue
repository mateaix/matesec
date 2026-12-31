<script setup lang="ts">
import SidebarBrand from './sidebar/SidebarBrand.vue'
import SidebarMenu from './sidebar/SidebarMenu.vue'
import SidebarStatus from './sidebar/SidebarStatus.vue'
import type { ConsoleView } from './sidebar/types'
import type { NodeStatus } from '../transport/adapter'

export type { ConsoleView }

defineProps<{
  activeView: ConsoleView
  status: NodeStatus
  modeLabel: string
  transportLabel: string
}>()

const emit = defineEmits<{
  select: [view: ConsoleView]
}>()
</script>

<template>
  <aside
    class="w-full lg:w-60 shrink-0 lg:h-full flex flex-col hairline-b lg:border-b-0 lg:hairline-e"
    style="background-color: var(--bg-surface)"
  >
    <SidebarBrand />
    <SidebarMenu :active-view="activeView" @select="emit('select', $event)" />
    <SidebarStatus :status="status" :mode-label="modeLabel" :transport-label="transportLabel" />
  </aside>
</template>
