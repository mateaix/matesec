<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Aim, DocumentCopy, Lock, Warning } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SeverityTag from '../common/SeverityTag.vue'
import { useI18n } from '../../i18n'
import { useIncidentStore } from '../../composables/useIncidentStore'
import { computeEventRiskScore, computeEventSeverity } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const open = defineModel<boolean>({ default: false })

const props = defineProps<{
  event: SecurityEvent | null
}>()

const emit = defineEmits<{
  investigate: [event: SecurityEvent]
  isolate: [sessionId: string]
}>()

const { locale, t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()
const { getStatus } = useIncidentStore()
const activeTab = ref<'overview' | 'context' | 'response'>('overview')

const drawerDirection = computed(() => (locale.value === 'ar' ? 'ltr' : 'rtl'))
const riskScore = computed(() => (props.event ? computeEventRiskScore(props.event) : 0))
const severity = computed(() => (props.event ? computeEventSeverity(props.event) : 'low'))

const severityBadgeStyle = computed(() => {
  switch (severity.value) {
    case 'critical':
      return { backgroundColor: 'var(--sev-critical-bg)', color: 'var(--sev-critical)' }
    case 'high':
      return { backgroundColor: 'var(--sev-high-bg)', color: 'var(--sev-high)' }
    case 'medium':
      return { backgroundColor: 'var(--sev-medium-bg)', color: 'var(--sev-medium)' }
    default:
      return { backgroundColor: 'var(--sev-low-bg)', color: 'var(--sev-low)' }
  }
})

const statusLabel = computed(() => {
  if (!props.event) return ''
  const st = getStatus(props.event.id)
  if (st === 'investigating') return t('statusInvestigating')
  if (st === 'contained') return t('statusContained')
  if (st === 'resolved') return t('statusResolved')
  return t('statusOpen')
})

watch(
  () => props.event?.id,
  () => {
    activeTab.value = 'overview'
  },
)

async function copyId() {
  if (!props.event) return
  try {
    await navigator.clipboard.writeText(props.event.id)
    ElMessage.success(t('copiedSuccess'))
  } catch {
    // ignore clipboard error
  }
}

function handleInvestigate() {
  if (!props.event) return
  const target = props.event
  open.value = false
  emit('investigate', target)
}
</script>

<template>
  <el-drawer
    v-model="open"
    :direction="drawerDirection"
    size="460px"
    append-to-body
    class="soc-inspector-drawer"
  >
    <template #header>
      <div v-if="event" class="flex items-start gap-2.5 min-w-0 flex-1 pe-2">
        <div
          class="w-8 h-8 rounded-md flex items-center justify-center shrink-0 mt-0.5"
          :style="severityBadgeStyle"
        >
          <el-icon :size="16"><Warning /></el-icon>
        </div>
        <div class="min-w-0 flex-1">
          <div class="text-[14px] font-semibold leading-snug break-all" style="color: var(--text-primary)">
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
      <div v-else class="text-[14px] font-semibold" style="color: var(--text-primary)">
        {{ t('eventDetailTitle') }}
      </div>
    </template>

    <template v-if="event">
      <!-- 3-Cell Summary Box -->
      <div class="grid grid-cols-3 gap-2.5 mb-4">
        <div class="rounded-lg p-2.5 border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
          <div class="text-[11px]" style="color: var(--text-muted)">{{ t('incidentRiskScoreLabel') }}</div>
          <div
            class="text-[18px] font-bold leading-tight mt-1 tabular-nums"
            :style="{ color: severityBadgeStyle.color }"
          >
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

      <el-tabs v-model="activeTab">
        <el-tab-pane :label="t('viewDetailsTab')" name="overview">
          <el-descriptions :column="1" border size="small">
            <el-descriptions-item :label="t('detailTime')">
              <span class="tabular-nums">{{ formatTime(event.timeMs, true) }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('detailSession')">
              <span class="font-mono-tech">{{ event.sessionId }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('colAction')">
              {{ localizeAction(event.action) }}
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

          <p v-if="event.reason" class="text-[12.5px] mt-3 leading-relaxed" style="color: var(--text-secondary)">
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
          <div class="space-y-2.5 text-[12.5px]" style="color: var(--text-secondary)">
            <p>{{ t('aiCopilotStep1') }}</p>
            <p>{{ t('aiCopilotStep2') }}</p>
            <p>{{ t('aiCopilotStep3') }}</p>
          </div>
        </el-tab-pane>
      </el-tabs>
    </template>

    <el-empty v-else :description="t('inspectorEmpty')" :image-size="72" />

    <template v-if="event" #footer>
      <div class="flex items-center gap-2 w-full">
        <el-button
          type="primary"
          class="flex-1"
          :icon="Aim"
          @click="handleInvestigate"
        >
          {{ t('btnInvestigate') }}
        </el-button>
        <el-button
          type="warning"
          plain
          :icon="Lock"
          @click="emit('isolate', event.sessionId)"
        >
          {{ t('isolateThisSession') }}
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>
