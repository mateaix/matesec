<script setup lang="ts">
import { computed, ref } from 'vue'
import { Aim, DocumentCopy, Lock, Warning } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SeverityTag from '../common/SeverityTag.vue'
import { useI18n } from '../../i18n'
import { useIncidentStore } from '../../composables/useIncidentStore'
import { computeEventRiskScore, computeEventSeverity } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  event: SecurityEvent | null
}>()

const emit = defineEmits<{
  investigate: [event: SecurityEvent]
  isolate: [sessionId: string]
}>()

const { t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()
const { getStatus } = useIncidentStore()
const activeTab = ref<'overview' | 'context' | 'response'>('overview')

const riskScore = computed(() => (props.event ? computeEventRiskScore(props.event) : 0))
const severity = computed(() => (props.event ? computeEventSeverity(props.event) : 'low'))
const statusLabel = computed(() => {
  if (!props.event) return ''
  const st = getStatus(props.event.id)
  if (st === 'investigating') return t('statusInvestigating')
  if (st === 'contained') return t('statusContained')
  if (st === 'resolved') return t('statusResolved')
  return t('statusOpen')
})

async function copyId() {
  if (!props.event) return
  try {
    await navigator.clipboard.writeText(props.event.id)
    ElMessage.success(t('copiedSuccess'))
  } catch {
    // ignore clipboard error
  }
}
</script>

<template>
  <el-card shadow="never" class="soc-card h-full flex flex-col">
    <template v-if="event">
      <div class="flex items-start gap-2.5 pb-3 hairline-b">
        <div
          class="w-8 h-8 rounded-md flex items-center justify-center shrink-0 mt-0.5"
          style="background-color: var(--sev-critical-bg); color: var(--sev-critical)"
        >
          <el-icon :size="16"><Warning /></el-icon>
        </div>
        <div class="min-w-0 flex-1">
          <div class="text-[13.5px] font-semibold leading-snug break-all" style="color: var(--text-primary)">
            {{ event.method }} {{ event.path }}
          </div>
          <div class="flex items-center gap-1.5 mt-0.5">
            <span class="text-[11px] font-mono-tech truncate" style="color: var(--text-muted)">
              {{ event.id }}
            </span>
            <el-button link size="small" :icon="DocumentCopy" class="!p-0 !h-4" @click="copyId" />
          </div>
        </div>
      </div>

      <el-tabs v-model="activeTab" class="mt-2">
        <el-tab-pane :label="t('viewDetailsTab')" name="overview">
          <!-- 3-Cell Summary Box -->
          <div class="grid grid-cols-3 gap-2 mb-3">
            <div class="rounded-lg p-2.5 border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
              <div class="text-[11px]" style="color: var(--text-muted)">{{ t('incidentRiskScoreLabel') }}</div>
              <div class="text-[18px] font-bold leading-tight mt-1 tabular-nums" style="color: var(--sev-critical)">
                {{ riskScore }}<span class="text-[11px] font-normal" style="color: var(--text-muted)">/100</span>
              </div>
            </div>
            <div class="rounded-lg p-2.5 border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
              <div class="text-[11px] mb-1.5" style="color: var(--text-muted)">{{ t('colSeverity') }}</div>
              <SeverityTag :level="severity" />
            </div>
            <div class="rounded-lg p-2.5 border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
              <div class="text-[11px] mb-1.5" style="color: var(--text-muted)">{{ t('colStatus') }}</div>
              <el-tag size="small" effect="plain" type="primary">{{ statusLabel }}</el-tag>
            </div>
          </div>

          <el-descriptions :column="1" border size="small">
            <el-descriptions-item :label="t('detailTime')">
              <span class="tabular-nums">{{ formatTime(event.timeMs, true) }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('detailSession')">
              <span class="font-mono-tech">{{ event.sessionId }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('colStage')">
              {{ localizeStage(event.stage) }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('colLatency')">
              <span class="font-mono-tech tabular-nums" style="color: var(--status-allow)">
                {{ formatNumber(event.latencyUs) }}µs
              </span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('detailRules')">
              <span class="font-mono-tech">{{ event.matchedRules.join(', ') || t('notAvailable') }}</span>
            </el-descriptions-item>
          </el-descriptions>

          <p v-if="event.reason" class="text-[12px] mt-3 leading-relaxed" style="color: var(--text-secondary)">
            {{ event.reason }}
          </p>
        </el-tab-pane>

        <el-tab-pane :label="t('viewContextTab')" name="context">
          <el-descriptions :column="1" border size="small">
            <el-descriptions-item :label="t('detailMcpTool')">
              <span class="font-mono-tech">{{ event.mcpTool || t('notAvailable') }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('detailMitre')">
              <span class="font-mono-tech" style="color: var(--status-dlp)">
                {{ event.mitreTactic || t('notAvailable') }} / {{ event.mitreTechnique || t('notAvailable') }}
              </span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('detailOwasp')">
              <span class="font-mono-tech" style="color: var(--status-honey)">
                {{ event.owaspLlm || t('notAvailable') }}
              </span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('kpiHoneyLoot')">
              {{ event.honeyLoot ? t('actionHoneyLoot') : t('notAvailable') }}
            </el-descriptions-item>
          </el-descriptions>
        </el-tab-pane>

        <el-tab-pane :label="t('viewResponseTab')" name="response">
          <div class="space-y-2.5 text-[12px]" style="color: var(--text-secondary)">
            <p>{{ t('aiCopilotStep1') }}</p>
            <p>{{ t('aiCopilotStep2') }}</p>
            <p>{{ t('aiCopilotStep3') }}</p>
          </div>
        </el-tab-pane>
      </el-tabs>

      <div class="pt-3 mt-3 hairline-t flex items-center gap-2">
        <el-button
          type="primary"
          size="small"
          class="flex-1"
          :icon="Aim"
          @click="emit('investigate', event)"
        >
          {{ t('btnInvestigate') }}
        </el-button>
        <el-button
          type="warning"
          plain
          size="small"
          :icon="Lock"
          @click="emit('isolate', event.sessionId)"
        >
          {{ t('isolateThisSession') }}
        </el-button>
      </div>
    </template>

    <el-empty v-else :description="t('inspectorEmpty')" :image-size="72" />
  </el-card>
</template>
