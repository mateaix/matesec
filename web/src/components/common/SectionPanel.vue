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
  <el-card
    shadow="never"
    class="soc-card overflow-hidden"
    :class="{ 'soc-card-flush': !padded }"
  >
    <template #header>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <h2 class="text-[14px] font-semibold leading-snug tracking-[-0.01em]" style="color: var(--text-primary)">
            {{ title }}
          </h2>
          <p v-if="subtitle" class="text-[12px] mt-0.5 leading-snug" style="color: var(--text-muted)">
            {{ subtitle }}
          </p>
        </div>
        <div v-if="$slots.actions" class="flex flex-wrap items-center gap-2 shrink-0">
          <slot name="actions" />
        </div>
      </div>
    </template>
    <slot />
  </el-card>
</template>
