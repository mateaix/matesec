<script setup lang="ts">
import { computed, type Component } from 'vue'
import { Aim, CircleCheck, DataLine, Lock, Monitor, Warning } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import { computeSecurityPostureScore, countBySeverity } from '../../utils/security'
import type { ConsoleView } from '../layout/sidebar/types'
import type { NodeStatus, SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  status: NodeStatus
  events: SecurityEvent[]
}>()

const emit = defineEmits<{
  navigate: [view: ConsoleView]
}>()

const { t, formatNumber } = useI18n()

const sevCounts = computed(() => countBySeverity(props.events))
const posture = computed(() => computeSecurityPostureScore(props.status))

const tiles = computed<{
  key: string
  label: string
  value: string
  suffix?: string
  sub: string
  color: string
  bg: string
  icon: Component
  target?: ConsoleView
}[]>(() => [
  {
    key: 'posture',
    label: t('kpiPostureScore'),
    value: formatNumber(posture.value),
    suffix: '/100',
    sub: t('modeActive'),
    color: 'var(--status-allow)',
    bg: 'var(--status-allow-bg)',
    icon: CircleCheck,
  },
  {
    key: 'high-risk',
    label: t('kpiHighRiskEvents'),
    value: formatNumber(sevCounts.value.critical + sevCounts.value.high),
    sub: `${t('sevCritical')} ${formatNumber(sevCounts.value.critical)} · ${t('sevHigh')} ${formatNumber(sevCounts.value.high)}`,
    color: 'var(--sev-critical)',
    bg: 'var(--sev-critical-bg)',
    icon: Warning,
    target: 'events',
  },
  {
    key: 'diverted',
    label: t('kpiDivertedTotal'),
    value: formatNumber(props.status.tarpittedTotal + props.status.blockedTotal),
    sub: `${t('actionTarpit')} ${formatNumber(props.status.tarpittedTotal)} · ${t('actionBlock')} ${formatNumber(props.status.blockedTotal)}`,
    color: 'var(--status-tarpit)',
    bg: 'var(--status-tarpit-bg)',
    icon: Aim,
    target: 'events',
  },
  {
    key: 'requests',
    label: t('kpiRequests'),
    value: formatNumber(props.status.requestsTotal),
    sub: t('kpiAllowedSub', { count: formatNumber(props.status.allowedTotal) }),
    color: 'var(--accent-text)',
    bg: 'var(--accent-soft)',
    icon: DataLine,
  },
  {
    key: 'nodes',
    label: t('sidebarAgentsLabel'),
    value: formatNumber(props.status.agentCount),
    sub: `${formatNumber(props.status.avgDecisionUs)}µs · ${t('kpiMaxLatency', { value: formatNumber(props.status.maxDecisionUs) })}`,
    color: 'var(--accent-cyan)',
    bg: 'var(--status-dlp-bg)',
    icon: Monitor,
    target: 'policy',
  },
  {
    key: 'shield',
    label: t('kpiShieldCount'),
    value: formatNumber(props.status.dlpRedactionsTotal + props.status.mcpPoisoningBlocked),
    sub: t('kpiDlpSub', { count: formatNumber(props.status.dlpRedactionsTotal) }),
    color: 'var(--status-honey)',
    bg: 'var(--status-honey-bg)',
    icon: Lock,
  },
])
</script>

<template>
  <section class="grid grid-cols-2 sm:grid-cols-3 2xl:grid-cols-6 gap-3.5">
    <el-card
      v-for="tile in tiles"
      :key="tile.key"
      shadow="never"
      class="soc-card"
      :class="{ 'soc-card-hover': Boolean(tile.target) }"
      @click="tile.target ? emit('navigate', tile.target) : undefined"
    >
      <div class="flex items-start gap-3">
        <div
          class="w-9 h-9 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
          :style="{ backgroundColor: tile.bg, color: tile.color }"
        >
          <el-icon :size="18">
            <component :is="tile.icon" />
          </el-icon>
        </div>
        <div class="min-w-0 flex-1">
          <div class="text-[12px] leading-snug" style="color: var(--text-muted)">
            {{ tile.label }}
          </div>
          <div class="flex items-baseline gap-1 mt-1">
            <span class="text-[22px] font-bold leading-none tabular-nums" style="color: var(--text-primary)">
              {{ tile.value }}
            </span>
            <span v-if="tile.suffix" class="text-[12px] tabular-nums" style="color: var(--text-muted)">
              {{ tile.suffix }}
            </span>
          </div>
          <div class="text-[11.5px] mt-1.5 leading-snug tabular-nums" style="color: var(--text-muted)">
            {{ tile.sub }}
          </div>
        </div>
      </div>
    </el-card>
  </section>
</template>
