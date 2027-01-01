<script setup lang="ts">
import { computed } from 'vue'
import { MagicStick, Right, Setting } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import { computeEventRiskScore } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
  activeModelLabel?: string
}>()

const emit = defineEmits<{
  investigate: [event: SecurityEvent]
  switchModel: []
}>()

const { t } = useI18n()

const topEvent = computed<SecurityEvent | null>(() => {
  if (!props.events.length) return null
  return [...props.events].sort((a, b) => computeEventRiskScore(b) - computeEventRiskScore(a))[0]
})
</script>

<template>
  <SectionPanel :title="t('aiCopilotTitle')" padded>
    <template #actions>
      <el-tag size="small" type="primary" effect="light">
        {{ t('aiCopilotTag') }}
      </el-tag>
    </template>

    <div class="flex flex-col justify-between gap-3 h-full">
      <div v-if="topEvent" class="flex items-start gap-3">
        <div
          class="w-9 h-9 rounded-lg flex items-center justify-center shrink-0"
          style="background-color: var(--accent-soft); color: var(--accent-text)"
        >
          <el-icon :size="18"><MagicStick /></el-icon>
        </div>
        <div class="flex-1 min-w-0 space-y-2 text-[12.5px]">
          <p class="leading-snug" style="color: var(--text-primary)">
            {{ t('aiCopilotSummary', { path: topEvent.path }) }}
          </p>
          <ol class="list-decimal ps-4 space-y-1 text-[12px]" style="color: var(--text-secondary)">
            <li>{{ t('aiCopilotStep1') }}</li>
            <li>{{ t('aiCopilotStep2') }}</li>
            <li>{{ t('aiCopilotStep3') }}</li>
          </ol>
          <div class="pt-1 flex justify-end">
            <el-button
              type="primary"
              size="small"
              @click="emit('investigate', topEvent)"
            >
              <span>{{ t('aiCopilotAction') }}</span>
              <el-icon class="ms-1"><Right /></el-icon>
            </el-button>
          </div>
        </div>
      </div>

      <div v-else class="text-[12.5px] py-2" style="color: var(--text-muted)">
        {{ t('aiCopilotEmpty') }}
      </div>

      <div class="pt-2 hairline-t flex items-center justify-between gap-2 text-[11.5px]">
        <span class="truncate font-mono-tech" style="color: var(--text-muted)">
          {{ t('aiCopilotEngineLabel', { model: activeModelLabel || 'matesec-l3-guard' }) }}
        </span>
        <el-button
          link
          type="primary"
          size="small"
          :icon="Setting"
          class="shrink-0"
          @click="emit('switchModel')"
        >
          {{ t('aiCopilotSwitchModelBtn') }}
        </el-button>
      </div>
    </div>
  </SectionPanel>
</template>
