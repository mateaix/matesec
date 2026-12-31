<script setup lang="ts">
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { SecurityEvent } from '../../transport/adapter'

defineProps<{
  events: SecurityEvent[]
}>()

const { t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()

function dotColor(action: string): string {
  if (action === 'block') return '#ef4444'
  if (action === 'tarpit') return '#f59e0b'
  if (action === 'allow') return '#10b981'
  return '#3b82f6'
}
</script>

<template>
  <SectionPanel
    :title="t('eventTimelineTitle')"
    :subtitle="t('eventTimelineSubtitle', { count: formatNumber(events.length) })"
    padded
  >
    <el-timeline v-if="events.length" class="!ps-1">
      <el-timeline-item
        v-for="ev in events.slice(0, 6)"
        :key="ev.id"
        :timestamp="formatTime(ev.timeMs, true)"
        placement="top"
        :color="dotColor(ev.action)"
      >
        <div class="flex flex-wrap items-center gap-2 text-[12.5px]">
          <el-tag size="small" effect="plain" type="primary">{{ localizeStage(ev.stage) }}</el-tag>
          <span class="font-mono-tech" style="color: var(--text-primary)">{{ ev.path }}</span>
          <el-tag size="small" effect="light" :type="ev.action === 'block' ? 'danger' : ev.action === 'allow' ? 'success' : 'warning'">
            {{ localizeAction(ev.action) }}
          </el-tag>
        </div>
      </el-timeline-item>
    </el-timeline>
    <el-empty v-else :description="t('eventsEmpty')" :image-size="60" />
  </SectionPanel>
</template>
