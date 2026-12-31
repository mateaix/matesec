<script setup lang="ts">
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { SecurityEvent } from '../../transport/adapter'

defineProps<{
  event: SecurityEvent
}>()

const { t, formatNumber, localizeAction, localizeStage } = useI18n()
</script>

<template>
  <SectionPanel :title="t('incidentSummaryTitle')" padded>
    <p v-if="event.reason" class="text-[12.5px] leading-relaxed mb-3" style="color: var(--text-secondary)">
      {{ event.reason }}
    </p>
    <el-descriptions :column="1" border size="small">
      <el-descriptions-item :label="t('colAction')">
        <el-tag size="small" effect="light" type="primary">{{ localizeAction(event.action) }}</el-tag>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailSession')">
        <span class="font-mono-tech">{{ event.sessionId }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('colStage')">
        {{ localizeStage(event.stage) }}
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailMcpTool')">
        <span class="font-mono-tech">{{ event.mcpTool || t('notAvailable') }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailMitre')">
        <span class="font-mono-tech" style="color: var(--status-dlp)">
          {{ event.mitreTechnique || t('notAvailable') }}
        </span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailOwasp')">
        <span class="font-mono-tech" style="color: var(--status-honey)">
          {{ event.owaspLlm || t('notAvailable') }}
        </span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('colLatency')">
        <span class="font-mono-tech tabular-nums" style="color: var(--status-allow)">
          {{ formatNumber(event.latencyUs) }}µs
        </span>
      </el-descriptions-item>
    </el-descriptions>
  </SectionPanel>
</template>
