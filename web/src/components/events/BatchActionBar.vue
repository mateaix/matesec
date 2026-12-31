<script setup lang="ts">
import { Download, Lock } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'

defineProps<{
  selectedCount: number
  totalCount: number
}>()

const emit = defineEmits<{
  isolate: []
  exportJson: []
}>()

const { t, formatNumber } = useI18n()
</script>

<template>
  <div
    class="px-4 py-2 hairline-b flex flex-wrap items-center justify-between gap-2 text-[12px]"
    style="background-color: var(--bg-subtle)"
  >
    <span style="color: var(--text-muted)" class="tabular-nums">
      {{ selectedCount ? t('selectedCount', { count: formatNumber(selectedCount) }) : t('eventsCountSummary', { shown: formatNumber(totalCount), total: formatNumber(totalCount) }) }}
    </span>
    <div class="flex items-center gap-2">
      <el-button
        size="small"
        type="warning"
        plain
        :icon="Lock"
        :disabled="!selectedCount"
        @click="emit('isolate')"
      >
        {{ t('batchIsolate') }}
      </el-button>
      <el-button
        size="small"
        :icon="Download"
        :disabled="!totalCount"
        @click="emit('exportJson')"
      >
        {{ t('batchExportJson') }}
      </el-button>
    </div>
  </div>
</template>
