<script setup lang="ts">
import { useI18n } from '../../../i18n'
import type { NodeStatus } from '../../../transport/adapter'

defineProps<{
  status: NodeStatus
  modeLabel: string
  transportLabel: string
}>()

const { t, formatNumber } = useI18n()
</script>

<template>
  <div class="hidden lg:block shrink-0 px-5 py-4 hairline-t space-y-2.5 text-[12px]">
    <div class="font-semibold" style="color: var(--text-primary)">
      {{ t('sidebarStatusTitle') }}
    </div>
    <div class="space-y-1.5" style="color: var(--text-muted)">
      <div class="flex items-center justify-between gap-2">
        <span>{{ t('sidebarModeLabel') }}</span>
        <span
          class="font-medium truncate max-w-[120px]"
          :style="{ color: status.panicEnabled ? 'var(--status-block)' : 'var(--status-allow)' }"
        >
          {{ modeLabel }}
        </span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span>{{ t('sidebarBundleLabel') }}</span>
        <span class="font-mono-tech tabular-nums" style="color: var(--text-secondary)">
          v{{ status.bundleVersion }}
        </span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span>{{ t('sidebarAgentsLabel') }}</span>
        <span class="font-mono-tech tabular-nums" style="color: var(--text-secondary)">
          {{ formatNumber(status.agentCount) }}
        </span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span>{{ t('sidebarTransportLabel') }}</span>
        <span class="truncate max-w-[120px]" style="color: var(--text-secondary)">
          {{ transportLabel }}
        </span>
      </div>
    </div>
  </div>
</template>
