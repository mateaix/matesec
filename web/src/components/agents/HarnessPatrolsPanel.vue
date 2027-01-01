<script setup lang="ts">
import { Clock, Refresh, VideoPlay } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import { formatPatrolName, formatPatrolSummary } from '../../utils/runtimeI18n'
import type { PatrolJobItem } from '../../transport/adapter'

defineProps<{
  patrols: PatrolJobItem[]
}>()

const emit = defineEmits<{
  toggle: [id: string, enabled: boolean]
  changeInterval: [id: string, intervalSec: number]
  runNow: [id: string]
}>()

const { t, formatTime } = useI18n()

const INTERVAL_OPTIONS = [15, 30, 45, 60, 300]

function statusType(status: string): 'success' | 'warning' | 'danger' | 'info' {
  if (status === 'ok') return 'success'
  if (status === 'warn') return 'warning'
  if (status === 'error') return 'danger'
  return 'info'
}

function patrolStatusLabel(status: string): string {
  switch (status) {
    case 'ok':
      return t('patrolOk')
    case 'idle':
      return t('patrolIdle')
    case 'warn':
      return t('patrolWarn')
    case 'error':
      return t('patrolError')
    default:
      return status
  }
}

function patrolDesc(job: PatrolJobItem): string {
  switch (job.id) {
    case 'patrol-circuit-recovery':
      return t('patrolDescCircuit')
    case 'patrol-killchain-sweep':
      return t('patrolDescKillchain')
    case 'patrol-stale-approvals':
      return t('patrolDescApprovals')
    case 'patrol-agent-heartbeat':
      return t('patrolDescHeartbeat')
    case 'patrol-storage-slim':
      return t('patrolDescStorageSlim')
    default:
      return job.description
  }
}
</script>

<template>
  <div class="space-y-4">
    <div>
      <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
        {{ t('mgrPatrolsTitle') }}
      </div>
      <div class="text-[12px] mt-0.5" style="color: var(--text-muted)">
        {{ t('mgrPatrolsSubtitle') }}
      </div>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
      <el-card v-for="job in patrols" :key="job.id" shadow="never" class="soc-card">
        <div class="flex items-start justify-between gap-2 mb-2">
          <div class="min-w-0">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="text-[13.5px] font-semibold" style="color: var(--text-primary)">
                {{ formatPatrolName(t, job) }}
              </span>
              <el-tag size="small" :type="statusType(job.last_status)" effect="light">
                {{ patrolStatusLabel(job.last_status) }}
              </el-tag>
            </div>
            <div class="text-[11px] font-mono-tech mt-0.5 truncate" style="color: var(--text-muted)">
              {{ job.id }}
            </div>
          </div>
          <el-switch
            :model-value="job.enabled"
            size="small"
            @change="(val: string | number | boolean) => emit('toggle', job.id, Boolean(val))"
          />
        </div>

        <div class="text-[12px] leading-relaxed mb-3" style="color: var(--text-secondary)">
          {{ patrolDesc(job) }}
        </div>

        <div
          class="px-2.5 py-2 rounded-lg border text-[11.5px] mb-3"
          style="background-color: var(--bg-subtle); border-color: var(--border-hairline); color: var(--text-primary)"
        >
          {{ formatPatrolSummary(t, job.last_summary) }}
        </div>

        <div class="flex items-center justify-between gap-2 flex-wrap">
          <div class="flex items-center gap-2 flex-wrap text-[11.5px]" style="color: var(--text-muted)">
            <span class="flex items-center gap-1">
              <el-icon><Clock /></el-icon>
              <span>{{ t('mgrPatrolIntervalLabel') }}</span>
            </span>
            <el-select
              :model-value="job.interval_sec"
              size="small"
              class="!w-20"
              @change="(val: number) => emit('changeInterval', job.id, val)"
            >
              <el-option v-for="sec in INTERVAL_OPTIONS" :key="sec" :value="sec" :label="`${sec}s`" />
            </el-select>
            <span class="flex items-center gap-1 tabular-nums">
              <el-icon><Refresh /></el-icon>
              <span>{{ t('mgrPatrolRunCountLabel') }}: {{ job.run_count }}</span>
            </span>
            <span v-if="job.last_run_ms > 0" class="tabular-nums">
              · {{ formatTime(job.last_run_ms) }}
            </span>
          </div>

          <el-button size="small" type="primary" plain :icon="VideoPlay" @click="emit('runNow', job.id)">
            {{ t('mgrPatrolRunNowBtn') }}
          </el-button>
        </div>
      </el-card>
    </div>
  </div>
</template>
