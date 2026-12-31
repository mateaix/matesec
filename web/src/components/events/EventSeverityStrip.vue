<script setup lang="ts">
import { computed, type Component } from 'vue'
import { InfoFilled, Lightning, Warning, WarningFilled } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import { countBySeverity, type SeverityLevel } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
  modelValue: 'all' | SeverityLevel
}>()

const emit = defineEmits<{
  'update:modelValue': [val: 'all' | SeverityLevel]
}>()

const { t, formatNumber } = useI18n()

const counts = computed(() => countBySeverity(props.events))

const cards = computed<{
  key: 'all' | SeverityLevel
  label: string
  count: number
  color: string
  bg: string
  icon: Component
}[]>(() => [
  {
    key: 'all',
    label: t('filterAll'),
    count: props.events.length,
    color: 'var(--accent-text)',
    bg: 'var(--accent-soft)',
    icon: Lightning,
  },
  {
    key: 'critical',
    label: t('sevCritical'),
    count: counts.value.critical,
    color: 'var(--sev-critical)',
    bg: 'var(--sev-critical-bg)',
    icon: WarningFilled,
  },
  {
    key: 'high',
    label: t('sevHigh'),
    count: counts.value.high,
    color: 'var(--sev-high)',
    bg: 'var(--sev-high-bg)',
    icon: Warning,
  },
  {
    key: 'medium',
    label: t('sevMedium'),
    count: counts.value.medium,
    color: 'var(--sev-medium)',
    bg: 'var(--sev-medium-bg)',
    icon: Warning,
  },
  {
    key: 'low',
    label: t('sevLow'),
    count: counts.value.low,
    color: 'var(--sev-low)',
    bg: 'var(--sev-low-bg)',
    icon: InfoFilled,
  },
])
</script>

<template>
  <section class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
    <el-card
      v-for="card in cards"
      :key="card.key"
      shadow="never"
      class="soc-card soc-card-hover"
      :class="{ 'soc-card-active': modelValue === card.key }"
      @click="emit('update:modelValue', card.key)"
    >
      <div class="flex items-center gap-3">
        <div
          class="w-9 h-9 rounded-lg flex items-center justify-center shrink-0"
          :style="{ backgroundColor: card.bg, color: card.color }"
        >
          <el-icon :size="18"><component :is="card.icon" /></el-icon>
        </div>
        <div class="min-w-0">
          <div class="text-[22px] font-bold leading-none tabular-nums" style="color: var(--text-primary)">
            {{ formatNumber(card.count) }}
          </div>
          <div class="text-[12px] mt-1 truncate" style="color: var(--text-muted)">
            {{ card.label }}
          </div>
        </div>
      </div>
    </el-card>
  </section>
</template>
