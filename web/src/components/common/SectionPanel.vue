<script setup lang="ts">
withDefaults(
  defineProps<{
    title: string
    subtitle?: string
    padded?: boolean
  }>(),
  {
    subtitle: '',
    padded: false,
  },
)
</script>

<template>
  <section class="surface-panel overflow-hidden">
    <div class="px-5 py-3.5 hairline-b flex flex-wrap items-center justify-between gap-3">
      <div class="min-w-0">
        <h2 class="text-[14px] font-semibold tracking-[-0.01em]" style="color: var(--text-primary)">
          {{ title }}
        </h2>
        <p v-if="subtitle" class="text-[12px] mt-0.5" style="color: var(--text-muted)">
          {{ subtitle }}
        </p>
      </div>
      <div v-if="$slots.actions" class="flex flex-wrap items-center gap-2 shrink-0">
        <slot name="actions" />
      </div>
    </div>
    <div :class="padded ? 'p-5' : undefined">
      <slot />
    </div>
  </section>
</template>
