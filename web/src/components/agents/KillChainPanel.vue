<script setup lang="ts">
import { computed } from 'vue'
import {
  Connection,
  Cpu,
  Delete,
  Lock,
  Share,
  Timer,
  VideoPlay,
  Warning,
} from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import type { KillChainSessionItem, KillChainSummaryItem } from '../../transport/adapter'

const props = defineProps<{
  summary: KillChainSummaryItem
  sessions: KillChainSessionItem[]
  selectedSession: KillChainSessionItem | null
}>()

const emit = defineEmits<{
  simulate: [scenario: 'slow-exfil' | 'priv-esc' | 'swarm-probe' | 'benign-human']
  select: [session: KillChainSessionItem]
  isolate: [sessionId: string]
  reset: [sessionId: string]
}>()

const { t } = useI18n()

const PHASE_ORDER = [
  'recon',
  'secret_access',
  'transform',
  'privilege_exec',
  'exfiltration',
  'persistence',
] as const

const activeSession = computed(() => props.selectedSession ?? props.sessions[0] ?? null)

const hitPhases = computed(() => {
  const set = new Set<string>()
  const s = activeSession.value
  if (!s) return set
  for (const e of s.edges) set.add(e.phase)
  return set
})

function phaseLabel(phase: string): string {
  switch (phase) {
    case 'recon':
      return t('kcPhaseRecon')
    case 'secret_access':
      return t('kcPhaseSecretAccess')
    case 'transform':
      return t('kcPhaseTransform')
    case 'privilege_exec':
      return t('kcPhasePrivilegeExec')
    case 'exfiltration':
      return t('kcPhaseExfiltration')
    case 'persistence':
      return t('kcPhasePersistence')
    default:
      return phase
  }
}

function phaseTagType(phase: string): 'info' | 'warning' | 'danger' | 'primary' {
  if (phase === 'exfiltration' || phase === 'persistence') return 'danger'
  if (phase === 'privilege_exec' || phase === 'secret_access') return 'warning'
  if (phase === 'transform') return 'primary'
  return 'info'
}

function classLabel(cls: string): string {
  switch (cls) {
    case 'adversarial_swarm':
      return t('kcClassSwarm')
    case 'autonomous_agent':
      return t('kcClassAutonomous')
    case 'assisted_copilot':
      return t('kcClassCopilot')
    default:
      return t('kcClassHuman')
  }
}

function classTagType(cls: string): 'success' | 'info' | 'warning' | 'danger' {
  if (cls === 'adversarial_swarm') return 'danger'
  if (cls === 'autonomous_agent') return 'warning'
  if (cls === 'assisted_copilot') return 'info'
  return 'success'
}

function botBarStatus(score: number): 'success' | 'warning' | 'exception' {
  if (score >= 70) return 'exception'
  if (score >= 40) return 'warning'
  return 'success'
}

function actionLabel(action: string): string {
  if (action === 'block') return t('actionBlock')
  if (action === 'tarpit') return t('actionTarpit')
  if (action === 'warn') return t('actionWarn')
  return t('actionAllow')
}

function actionTagType(action: string): 'success' | 'warning' | 'danger' {
  if (action === 'block') return 'danger'
  if (action === 'tarpit' || action === 'warn') return 'warning'
  return 'success'
}

function stepDeltaMs(index: number): string {
  const s = activeSession.value
  if (!s || index <= 0) return '0ms'
  const prev = s.edges[index - 1]
  const curr = s.edges[index]
  if (!prev || !curr) return '0ms'
  const dt = Math.max(0, curr.timestamp_ms - prev.timestamp_ms)
  return `+${dt}ms`
}

const isRoboticCadence = computed(() => {
  const s = activeSession.value
  if (!s) return false
  return s.call_count >= 3 && s.interval_cv < 0.3
})
</script>

<template>
  <div class="space-y-4">
    <!-- Header -->
    <div class="flex items-start justify-between gap-3 flex-wrap">
      <div>
        <div class="text-[15px] font-semibold" style="color: var(--text-primary)">
          {{ t('kcTitle') }}
        </div>
        <div class="text-[12px] mt-0.5" style="color: var(--text-muted)">
          {{ t('kcSubtitle') }}
        </div>
      </div>
      <div class="flex flex-wrap gap-1.5">
        <el-button size="small" type="danger" plain :icon="VideoPlay" @click="emit('simulate', 'slow-exfil')">
          {{ t('kcScenarioSlowExfil') }}
        </el-button>
        <el-button size="small" type="warning" plain :icon="VideoPlay" @click="emit('simulate', 'priv-esc')">
          {{ t('kcScenarioPrivEsc') }}
        </el-button>
        <el-button size="small" plain :icon="VideoPlay" @click="emit('simulate', 'swarm-probe')">
          {{ t('kcScenarioSwarmProbe') }}
        </el-button>
        <el-button size="small" type="success" plain :icon="VideoPlay" @click="emit('simulate', 'benign-human')">
          {{ t('kcScenarioBenignHuman') }}
        </el-button>
      </div>
    </div>

    <!-- 4 KPI Cards -->
    <div class="grid grid-cols-2 xl:grid-cols-4 gap-3">
      <el-card shadow="never" class="soc-card">
        <div class="flex items-center gap-2 text-[11.5px]" style="color: var(--text-muted)">
          <el-icon><Connection /></el-icon>
          <span>{{ t('kcKpiTracked') }}</span>
        </div>
        <div class="text-[20px] font-semibold tabular-nums mt-1" style="color: var(--text-primary)">
          {{ summary.tracked_sessions }}
        </div>
      </el-card>
      <el-card shadow="never" class="soc-card">
        <div class="flex items-center gap-2 text-[11.5px]" style="color: var(--text-muted)">
          <el-icon><Share /></el-icon>
          <span>{{ t('kcKpiActive') }}</span>
        </div>
        <div
          class="text-[20px] font-semibold tabular-nums mt-1"
          :style="{ color: summary.active_killchains > 0 ? 'var(--sev-critical)' : 'var(--status-allow)' }"
        >
          {{ summary.active_killchains }}
        </div>
      </el-card>
      <el-card shadow="never" class="soc-card">
        <div class="flex items-center gap-2 text-[11.5px]" style="color: var(--text-muted)">
          <el-icon><Cpu /></el-icon>
          <span>{{ t('kcKpiAutonomous') }}</span>
        </div>
        <div
          class="text-[20px] font-semibold tabular-nums mt-1"
          :style="{ color: summary.autonomous_agents > 0 ? 'var(--sev-medium)' : 'var(--text-primary)' }"
        >
          {{ summary.autonomous_agents }}
        </div>
      </el-card>
      <el-card shadow="never" class="soc-card">
        <div class="flex items-center gap-2 text-[11.5px]" style="color: var(--text-muted)">
          <el-icon><Lock /></el-icon>
          <span>{{ t('kcKpiIsolated') }}</span>
        </div>
        <div class="text-[20px] font-semibold tabular-nums mt-1" style="color: var(--text-primary)">
          {{ summary.isolated_sessions }}
        </div>
      </el-card>
    </div>

    <!-- Main Split: 6-Stage Kill-Chain Flow + Behavioral Fingerprint -->
    <div class="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
      <el-card shadow="never" class="soc-card xl:col-span-7">
        <div class="flex items-center justify-between gap-2 flex-wrap mb-3">
          <div class="text-[13.5px] font-semibold" style="color: var(--text-primary)">
            {{ t('kcGraphTitle') }}
          </div>
          <div v-if="activeSession" class="flex items-center gap-2 flex-wrap">
            <span class="text-[11.5px] font-mono-tech" style="color: var(--text-muted)">
              {{ activeSession.session_id }}
            </span>
            <el-button
              v-if="!activeSession.isolated"
              size="small"
              type="warning"
              plain
              :icon="Lock"
              @click="emit('isolate', activeSession.session_id)"
            >
              {{ t('kcIsolateBtn') }}
            </el-button>
            <el-button
              size="small"
              plain
              :icon="Delete"
              @click="emit('reset', activeSession.session_id)"
            >
              {{ t('kcResetBtn') }}
            </el-button>
          </div>
        </div>

        <template v-if="activeSession">
          <!-- 6-Stage Progression Strip -->
          <div class="grid grid-cols-2 sm:grid-cols-3 gap-2 mb-3">
            <div
              v-for="ph in PHASE_ORDER"
              :key="ph"
              class="px-2 py-2 rounded-lg border text-center transition-colors"
              :style="
                hitPhases.has(ph)
                  ? {
                      borderColor:
                        ph === 'exfiltration' || ph === 'persistence'
                          ? 'var(--sev-critical)'
                          : ph === 'privilege_exec' || ph === 'secret_access'
                            ? 'var(--sev-medium)'
                            : 'var(--el-color-primary)',
                      backgroundColor: 'var(--bg-subtle)',
                      color: 'var(--text-primary)',
                    }
                  : {
                      borderColor: 'var(--border-hairline)',
                      color: 'var(--text-muted)',
                      opacity: 0.65,
                    }
              "
            >
              <div class="text-[11.5px] font-medium leading-tight">
                {{ phaseLabel(ph) }}
              </div>
            </div>
          </div>

          <!-- Matched Kill-Chain Rule Banner -->
          <div
            class="p-2.5 rounded-lg border mb-3 flex items-center justify-between gap-2 flex-wrap"
            style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
          >
            <template v-if="activeSession.matched_rule">
              <div class="flex items-center gap-2 flex-wrap">
                <el-tag size="small" type="danger" effect="dark" class="font-mono-tech">
                  {{ activeSession.matched_rule.chain_id }}
                </el-tag>
                <span class="text-[12px] font-semibold" style="color: var(--text-primary)">
                  {{ activeSession.matched_rule.name }}
                </span>
              </div>
              <div class="flex items-center gap-1.5 flex-wrap">
                <el-tag size="small" type="warning" effect="plain" class="font-mono-tech">
                  {{ activeSession.matched_rule.mitre_technique }}
                </el-tag>
                <el-tag size="small" effect="plain" class="font-mono-tech">
                  {{ activeSession.matched_rule.owasp_llm }}
                </el-tag>
                <el-tag
                  v-if="activeSession.isolated"
                  size="small"
                  type="danger"
                  effect="light"
                >
                  {{ t('kcIsolatedTag') }}
                </el-tag>
              </div>
            </template>
            <template v-else>
              <div class="flex items-center gap-2 text-[12px]" style="color: var(--status-allow)">
                <el-tag size="small" type="success" effect="light">
                  {{ t('kcCleanTag') }}
                </el-tag>
                <span>{{ t('kcNoRuleMatch') }}</span>
              </div>
            </template>
          </div>

          <!-- Step-by-step Tool Flow -->
          <div class="space-y-2 max-h-72 overflow-y-auto soc-scroll">
            <div
              v-for="(edge, idx) in activeSession.edges"
              :key="edge.step_index"
              class="p-2.5 rounded-lg border flex items-center justify-between gap-2 flex-wrap sm:flex-nowrap"
              style="border-color: var(--border-hairline)"
            >
              <div class="flex items-center gap-1.5 min-w-0 flex-wrap">
                <span
                  class="text-[11px] font-mono-tech font-semibold px-1.5 py-0.5 rounded shrink-0"
                  style="background-color: var(--bg-subtle); color: var(--text-muted)"
                >
                  #{{ edge.step_index }}
                </span>
                <span class="text-[12px] font-mono-tech font-semibold shrink-0" style="color: var(--text-primary)">
                  {{ edge.tool || 'http' }}
                </span>
                <span class="text-[11px] font-mono-tech truncate max-w-[130px]" style="color: var(--text-muted)">
                  {{ edge.path }}
                </span>
                <el-tag size="small" :type="phaseTagType(edge.phase)" effect="plain" class="shrink-0">
                  {{ phaseLabel(edge.phase) }}
                </el-tag>
                <el-tag v-if="edge.tainted" size="small" type="warning" effect="light" class="shrink-0">
                  {{ t('kcTaintedTag') }}
                </el-tag>
              </div>
              <div class="flex items-center gap-1.5 shrink-0 whitespace-nowrap">
                <span class="text-[11px] font-mono-tech tabular-nums" style="color: var(--text-muted)">
                  {{ stepDeltaMs(idx) }}
                </span>
                <span class="text-[11px] font-mono-tech tabular-nums" style="color: var(--text-secondary)">
                  H={{ edge.entropy.toFixed(2) }}
                </span>
                <el-tag size="small" :type="actionTagType(edge.action)" effect="light">
                  {{ actionLabel(edge.action) }}
                </el-tag>
              </div>
            </div>
          </div>
        </template>
        <el-empty v-else :description="t('kcEmptySessions')" :image-size="56" />
      </el-card>

      <!-- Right Column: Behavioral Fingerprint Card -->
      <el-card shadow="never" class="soc-card xl:col-span-5">
        <div class="flex items-center justify-between gap-2 mb-3 flex-wrap">
          <div class="text-[13.5px] font-semibold" style="color: var(--text-primary)">
            {{ t('kcFpTitle') }}
          </div>
          <el-tag
            v-if="activeSession"
            size="small"
            :type="classTagType(activeSession.classification)"
            effect="dark"
          >
            {{ classLabel(activeSession.classification) }}
          </el-tag>
        </div>

        <template v-if="activeSession">
          <div class="mb-4">
            <div class="flex items-center justify-between text-[12px] mb-1.5">
              <span style="color: var(--text-muted)">{{ t('kcBotScoreLabel') }}</span>
              <span class="font-mono-tech font-semibold tabular-nums" style="color: var(--text-primary)">
                {{ activeSession.bot_score }}/100
              </span>
            </div>
            <el-progress
              :percentage="activeSession.bot_score"
              :status="botBarStatus(activeSession.bot_score)"
              :stroke-width="10"
              :show-text="false"
            />
          </div>

          <div class="grid grid-cols-2 gap-2.5">
            <div
              class="p-2.5 rounded-lg border"
              style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
            >
              <div class="flex items-center gap-1 text-[11px]" style="color: var(--text-muted)">
                <el-icon><Timer /></el-icon>
                <span>{{ t('kcMeanIntervalLabel') }}</span>
              </div>
              <div class="text-[16px] font-mono-tech font-semibold tabular-nums mt-1" style="color: var(--text-primary)">
                {{ activeSession.mean_interval_ms }}ms
              </div>
            </div>

            <div
              class="p-2.5 rounded-lg border"
              style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
            >
              <div class="text-[11px]" style="color: var(--text-muted)">
                {{ t('kcIntervalCvLabel') }}
              </div>
              <div class="text-[16px] font-mono-tech font-semibold tabular-nums mt-1" style="color: var(--text-primary)">
                {{ activeSession.interval_cv.toFixed(2) }}
              </div>
              <div
                class="text-[10.5px] mt-0.5 truncate"
                :style="{ color: isRoboticCadence ? 'var(--sev-critical)' : 'var(--status-allow)' }"
              >
                {{ isRoboticCadence ? t('kcCadenceRobotic') : t('kcCadenceHuman') }}
              </div>
            </div>

            <div
              class="p-2.5 rounded-lg border"
              style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
            >
              <div class="text-[11px]" style="color: var(--text-muted)">
                {{ t('kcAvgEntropyLabel') }}
              </div>
              <div class="text-[16px] font-mono-tech font-semibold tabular-nums mt-1" style="color: var(--text-primary)">
                {{ activeSession.avg_entropy.toFixed(2) }}
              </div>
            </div>

            <div
              class="p-2.5 rounded-lg border"
              style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
            >
              <div class="flex items-center gap-1 text-[11px]" style="color: var(--text-muted)">
                <el-icon><Warning /></el-icon>
                <span>{{ t('kcRetriesLabel') }}</span>
              </div>
              <div
                class="text-[16px] font-mono-tech font-semibold tabular-nums mt-1"
                :style="{ color: activeSession.retry_after_block_count > 0 ? 'var(--sev-critical)' : 'var(--text-primary)' }"
              >
                {{ activeSession.retry_after_block_count }}
              </div>
            </div>
          </div>

          <div
            v-if="activeSession.last_checkpoint_id"
            class="mt-3 px-2.5 py-2 rounded-lg border text-[11.5px] flex items-center justify-between gap-2"
            style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
          >
            <span style="color: var(--text-muted)">{{ t('runtimeCheckpointsTitle') }}</span>
            <span class="font-mono-tech truncate" style="color: var(--text-primary)">
              {{ activeSession.last_checkpoint_id }}
            </span>
          </div>
        </template>
        <el-empty v-else :description="t('kcEmptySessions')" :image-size="56" />
      </el-card>
    </div>

    <!-- Bottom Card: Tracked Sessions Table -->
    <el-card shadow="never" class="soc-card">
      <div class="text-[13.5px] font-semibold mb-2.5" style="color: var(--text-primary)">
        {{ t('kcSessionsTitle') }} ({{ sessions.length }})
      </div>

      <el-table
        v-if="sessions.length"
        :data="sessions"
        size="small"
        class="w-full"
        highlight-current-row
        @row-click="(row: KillChainSessionItem) => emit('select', row)"
      >
        <el-table-column prop="session_id" :label="t('colSession')" min-width="160">
          <template #default="{ row }">
            <span class="font-mono-tech text-[11.5px] cursor-pointer">{{ row.session_id }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('kcColClass')" min-width="135">
          <template #default="{ row }">
            <el-tag size="small" :type="classTagType(row.classification)" effect="light">
              {{ classLabel(row.classification) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('kcColBotScore')" width="100" align="center">
          <template #default="{ row }">
            <span class="font-mono-tech tabular-nums text-[12px]">{{ row.bot_score }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('kcColHighestPhase')" min-width="125">
          <template #default="{ row }">
            <el-tag size="small" :type="phaseTagType(row.highest_phase)" effect="plain">
              {{ phaseLabel(row.highest_phase) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('kcColChains')" min-width="120">
          <template #default="{ row }">
            <div class="flex flex-wrap gap-1">
              <el-tag
                v-for="cid in row.active_chains"
                :key="cid"
                size="small"
                type="danger"
                effect="plain"
                class="font-mono-tech"
              >
                {{ cid }}
              </el-tag>
              <span v-if="!row.active_chains?.length" class="text-[11px]" style="color: var(--text-muted)">—</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="call_count" :label="t('kcColCalls')" width="80" align="center" />
        <el-table-column :label="t('colStatus')" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="row.isolated ? 'danger' : 'success'" effect="light">
              {{ row.isolated ? t('kcIsolatedTag') : t('kcCleanTag') }}
            </el-tag>
          </template>
        </el-table-column>
      </el-table>
      <div v-else class="text-[12px] py-3 text-center" style="color: var(--text-muted)">
        {{ t('kcEmptySessions') }}
      </div>
    </el-card>
  </div>
</template>
