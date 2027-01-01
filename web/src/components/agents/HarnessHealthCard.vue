<script setup lang="ts">
import { computed } from 'vue'
import { Coin, Cpu, Refresh, Timer } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import type { RuntimeHealthItem } from '../../transport/adapter'

const props = defineProps<{
  health: RuntimeHealthItem
}>()

const emit = defineEmits<{
  slim: []
}>()

const { t } = useI18n()

function fmtBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 KB'
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
  return `${(bytes / 1024).toFixed(1)} KB`
}

const storageLabel = computed(() => {
  const s = props.health.storage
  return `${fmtBytes(s.db_bytes)} / ${fmtBytes(s.wal_bytes)}`
})
</script>

<template>
  <el-card shadow="never" class="soc-card">
    <div class="flex items-center justify-between gap-2 flex-wrap mb-3">
      <div class="flex items-center gap-2 text-[13.5px] font-semibold" style="color: var(--text-primary)">
        <el-icon><Timer /></el-icon>
        <span>{{ t('mgrHealthTitle') }}</span>
      </div>
      <el-button size="small" type="primary" plain :icon="Refresh" @click="emit('slim')">
        {{ t('mgrSlimBtn') }}
      </el-button>
    </div>

    <div class="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2.5">
      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[10.5px]" style="color: var(--text-muted)">{{ t('mgrP50Label') }}</div>
        <div class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5" style="color: var(--status-allow)">
          {{ health.p50_us }}µs
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[10.5px]" style="color: var(--text-muted)">{{ t('mgrP95Label') }}</div>
        <div class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5" style="color: var(--text-primary)">
          {{ health.p95_us }}µs
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[10.5px]" style="color: var(--text-muted)">{{ t('mgrP99Label') }}</div>
        <div
          class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5"
          :style="{ color: health.p99_us >= 2000 ? 'var(--sev-medium)' : 'var(--status-allow)' }"
        >
          {{ health.p99_us }}µs
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="flex items-center gap-1 text-[10.5px]" style="color: var(--text-muted)">
          <el-icon><Cpu /></el-icon>
          <span>{{ t('mgrGoroutinesLabel') }}</span>
        </div>
        <div class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5" style="color: var(--text-primary)">
          {{ health.goroutines }}
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[10.5px]" style="color: var(--text-muted)">{{ t('mgrHeapLabel') }}</div>
        <div class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5" style="color: var(--text-primary)">
          {{ health.heap_alloc_mb.toFixed(1) }} MB
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[10.5px]" style="color: var(--text-muted)">{{ t('mgrPanicRecovLabel') }}</div>
        <div
          class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5"
          :style="{ color: health.panic_recoveries > 0 ? 'var(--sev-critical)' : 'var(--status-allow)' }"
        >
          {{ health.panic_recoveries }}
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[10.5px]" style="color: var(--text-muted)">{{ t('mgrBurstShedLabel') }}</div>
        <div
          class="text-[14px] font-mono-tech font-semibold tabular-nums mt-0.5"
          :style="{ color: health.burst_shed_count > 0 ? 'var(--sev-medium)' : 'var(--text-primary)' }"
        >
          {{ health.burst_shed_count }}
        </div>
      </div>

      <div
        class="px-2.5 py-2 rounded-lg border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="flex items-center gap-1 text-[10.5px]" style="color: var(--text-muted)">
          <el-icon><Coin /></el-icon>
          <span>{{ t('mgrStorageLabel') }}</span>
        </div>
        <div class="text-[12px] font-mono-tech font-semibold tabular-nums mt-1 truncate" style="color: var(--text-primary)">
          {{ storageLabel }}
        </div>
      </div>
    </div>
  </el-card>
</template>
