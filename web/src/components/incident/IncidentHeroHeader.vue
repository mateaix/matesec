<script setup lang="ts">
import { computed } from 'vue'
import { ArrowRight, DocumentCopy, WarningFilled } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SeverityTag from '../common/SeverityTag.vue'
import { useI18n } from '../../i18n'
import { computeEventRiskScore, computeEventSeverity, type IncidentStatus } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  event: SecurityEvent
  correlatedCount: number
  sessionCount: number
}>()

const status = defineModel<IncidentStatus>('status', { required: true })
const activeTab = defineModel<'summary' | 'graph' | 'timeline' | 'evidence'>('tab', { required: true })

const emit = defineEmits<{
  back: []
}>()

const { t, formatNumber, formatTime } = useI18n()

const riskScore = computed(() => computeEventRiskScore(props.event))
const severity = computed(() => computeEventSeverity(props.event))

async function copyId() {
  try {
    await navigator.clipboard.writeText(props.event.id)
    ElMessage.success(t('copiedSuccess'))
  } catch {
    // ignore clipboard error
  }
}
</script>

<template>
  <div class="space-y-3">
    <el-breadcrumb :separator-icon="ArrowRight">
      <el-breadcrumb-item>
        <a href="javascript:void(0)" @click="emit('back')">{{ t('incidentBreadcrumbRoot') }}</a>
      </el-breadcrumb-item>
      <el-breadcrumb-item>{{ t('incidentBreadcrumbDetail') }}</el-breadcrumb-item>
    </el-breadcrumb>

    <el-card shadow="never" class="soc-card soc-card-flush">
      <div class="p-4 flex flex-wrap items-center justify-between gap-4">
        <div class="flex items-start gap-3 min-w-0">
          <div
            class="w-10 h-10 rounded-lg flex items-center justify-center shrink-0"
            style="background-color: var(--sev-critical-bg); color: var(--sev-critical)"
          >
            <el-icon :size="20"><WarningFilled /></el-icon>
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <h2 class="text-[16px] md:text-[18px] font-semibold tracking-[-0.015em] break-all" style="color: var(--text-primary)">
                {{ event.method }} {{ event.path }}
                <span v-if="event.mcpTool" style="color: var(--accent-text)"> [{{ event.mcpTool }}]</span>
              </h2>
              <SeverityTag :level="severity" size="default" />
            </div>
            <div class="flex items-center gap-1.5 text-[12px] mt-1 font-mono-tech tabular-nums" style="color: var(--text-muted)">
              <span>{{ event.id }} · {{ formatTime(event.timeMs, true) }}</span>
              <el-button link size="small" :icon="DocumentCopy" class="!p-0 !h-4" @click="copyId" />
            </div>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-5 shrink-0">
          <div>
            <div class="text-[11px]" style="color: var(--text-muted)">{{ t('incidentRiskScoreLabel') }}</div>
            <div class="text-[22px] font-bold leading-tight tabular-nums" style="color: var(--sev-critical)">
              {{ riskScore }}<span class="text-[12px] font-normal" style="color: var(--text-muted)">/100</span>
            </div>
          </div>
          <div>
            <div class="text-[11px]" style="color: var(--text-muted)">{{ t('incidentCorrelatedLabel') }}</div>
            <div class="text-[20px] font-semibold leading-tight tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(correlatedCount) }}
            </div>
          </div>
          <div>
            <div class="text-[11px]" style="color: var(--text-muted)">{{ t('incidentSessionsLabel') }}</div>
            <div class="text-[20px] font-semibold leading-tight tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(sessionCount) }}
            </div>
          </div>
          <div>
            <div class="text-[11px] mb-1" style="color: var(--text-muted)">{{ t('incidentStatusLabel') }}</div>
            <el-select v-model="status" size="small" class="!w-28">
              <el-option :label="t('statusOpen')" value="open" />
              <el-option :label="t('statusInvestigating')" value="investigating" />
              <el-option :label="t('statusContained')" value="contained" />
              <el-option :label="t('statusResolved')" value="resolved" />
            </el-select>
          </div>
        </div>
      </div>

      <div class="px-4 hairline-t">
        <el-tabs v-model="activeTab" class="!mb-0">
          <el-tab-pane :label="t('tabSummary')" name="summary" />
          <el-tab-pane :label="t('tabGraph')" name="graph" />
          <el-tab-pane :label="t('tabTimeline')" name="timeline" />
          <el-tab-pane :label="t('tabEvidence')" name="evidence" />
        </el-tabs>
      </div>
    </el-card>
  </div>
</template>
