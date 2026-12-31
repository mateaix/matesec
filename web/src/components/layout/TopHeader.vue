<script setup lang="ts">
import HeaderToolbar from './HeaderToolbar.vue'

defineProps<{
  title: string
  simulating: boolean
}>()

const emit = defineEmits<{
  simulate: []
}>()
</script>

<template>
  <header
    class="min-h-16 lg:h-16 shrink-0 px-5 md:px-7 py-2.5 lg:py-0 hairline-b box-border flex flex-wrap items-center justify-between gap-3"
    style="background-color: var(--bg-surface)"
  >
    <h1 class="text-[18px] font-semibold tracking-[-0.02em] truncate" style="color: var(--text-primary)">
      {{ title }}
    </h1>

    <HeaderToolbar :simulating="simulating" @simulate="emit('simulate')" />
  </header>
</template>
