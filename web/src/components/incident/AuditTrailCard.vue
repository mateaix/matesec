<script setup lang="ts">
import { computed } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  event: SecurityEvent
  extraLogs: { timeMs: number; message: string }[]
}>()

const { t, formatTime, localizeAction } = useI18n()

const trail = computed(() => {
  const base = [
    { timeMs: props.event.timeMs, message: t('auditCreated'), color: '#3b82f6' },
    { timeMs: props.event.timeMs + 2, message: t('auditEnriched'), color: '#38bdf8' },
  ]
  if (props.event.matchedRules.length) {
    base.push({
      timeMs: props.event.timeMs + 5,
      message: t('auditPolicyMatched', { rules: props.event.matchedRules.join(', ') }),
      color: '#a78bfa',
    })
  }
  base.push({
    timeMs: props.event.timeMs + 8,
    message: t('auditActionApplied', { action: localizeAction(props.event.action) }),
    color: props.event.action === 'block' ? '#ef4444' : '#f59e0b',
  })
  for (const log of props.extraLogs) {
    base.push({ timeMs: log.timeMs, message: log.message, color: '#10b981' })
  }
  return base
})
</script>

<template>
  <SectionPanel :title="t('auditTrailTitle')" padded>
    <el-timeline class="!ps-1">
      <el-timeline-item
        v-for="(item, idx) in trail"
        :key="idx"
        :timestamp="formatTime(item.timeMs, true)"
        :color="item.color"
      >
        <span class="text-[12.5px]" style="color: var(--text-secondary)">{{ item.message }}</span>
      </el-timeline-item>
    </el-timeline>
  </SectionPanel>
</template>
