<script setup lang="ts">
import SimulateDrillButton from '../controls/SimulateDrillButton.vue'
import LocaleSwitcher from '../controls/LocaleSwitcher.vue'
import ThemeSwitcher from '../controls/ThemeSwitcher.vue'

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

    <div class="flex flex-wrap items-center gap-2.5">
      <SimulateDrillButton :loading="simulating" @trigger="emit('simulate')" />
      <LocaleSwitcher />
      <ThemeSwitcher />
    </div>
  </header>
</template>
