<script setup lang="ts">
import GlobalSearchTrigger from '../controls/GlobalSearchTrigger.vue'
import SimulateDrillButton from '../controls/SimulateDrillButton.vue'
import LocaleSwitcher from '../controls/LocaleSwitcher.vue'
import ThemeSwitcher from '../controls/ThemeSwitcher.vue'

defineProps<{
  simulating: boolean
}>()

const emit = defineEmits<{
  simulate: []
  openSearch: []
}>()
</script>

<template>
  <div class="flex items-center gap-1.5">
    <GlobalSearchTrigger @open="emit('openSearch')" />
    <SimulateDrillButton :loading="simulating" @trigger="emit('simulate')" />
    <span
      class="hidden sm:block h-4 w-px mx-0.5 shrink-0"
      style="background-color: var(--border-hairline)"
      aria-hidden="true"
    />
    <LocaleSwitcher />
    <ThemeSwitcher />
  </div>
</template>
