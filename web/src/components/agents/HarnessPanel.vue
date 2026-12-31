<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import { Plus, Refresh, VideoPlay } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import type {
  HarnessConfigItem,
  HarnessDryRunInput,
  HarnessTraceItem,
  ToolGuardRuleItem,
} from '../../transport/adapter'

const props = defineProps<{
  config: HarnessConfigItem
  traces: HarnessTraceItem[]
  lastTrace: HarnessTraceItem | null
}>()

const emit = defineEmits<{
  save: [cfg: HarnessConfigItem]
  resetGuards: []
  dryRun: [input: HarnessDryRunInput]
}>()

const { t, formatTime } = useI18n()

const local = reactive<HarnessConfigItem>(JSON.parse(JSON.stringify(props.config)))
const addRuleOpen = ref(false)
const newRule = reactive<ToolGuardRuleItem>({
  id: '',
  name: '',
  pattern: '',
  action: 'block',
  severity: 'high',
  category: 'custom',
  reason: '',
  enabled: true,
})

const sim = reactive<HarnessDryRunInput>({
  tool_name: 'bash',
  command_or_args: 'rm -rf /etc/matesec',
  consecutive_calls: 1,
  estimated_input_tokens: 4000,
})

const ratioPercent = ref(Math.round((props.config.compaction?.threshold_ratio ?? 0.78) * 100))

watch(
  () => props.config,
  (c) => {
    Object.assign(local, JSON.parse(JSON.stringify(c)))
    ratioPercent.value = Math.round((c.compaction?.threshold_ratio ?? 0.78) * 100)
  },
  { deep: true },
)

function saveAll() {
  local.compaction.threshold_ratio = Math.round(ratioPercent.value) / 100
  emit('save', JSON.parse(JSON.stringify(local)))
}

function openAddRule() {
  Object.assign(newRule, {
    id: `TG-C${Date.now() % 1000}`,
    name: '',
    pattern: '',
    action: 'block',
    severity: 'high',
    category: 'custom',
    reason: 'Custom security guard rule.',
    enabled: true,
  })
  addRuleOpen.value = true
}

function submitRule() {
  if (!newRule.name.trim() || !newRule.pattern.trim()) return
  local.tool_guard_rules.push(JSON.parse(JSON.stringify(newRule)))
  addRuleOpen.value = false
  saveAll()
}

function outcomeTagType(outcome: string): 'success' | 'warning' | 'danger' {
  if (outcome === 'allowed') return 'success'
  if (outcome === 'confirm') return 'warning'
  return 'danger'
}

function outcomeLabel(outcome: string): string {
  if (outcome === 'allowed') return t('harnessOutcomeAllowed')
  if (outcome === 'confirm') return t('harnessOutcomeConfirm')
  if (outcome === 'loop_broken') return t('harnessOutcomeLoopBroken')
  return t('harnessOutcomeBlocked')
}

function stepType(status: string): 'success' | 'warning' | 'danger' | 'primary' {
  if (status === 'block') return 'danger'
  if (status === 'confirm' || status === 'warn') return 'warning'
  return 'success'
}
</script>

<template>
  <div class="space-y-4">
    <!-- Top Row: Runtime Limits + Compaction -->
    <div class="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <el-card shadow="never" class="soc-card xl:col-span-8">
        <div class="flex items-center justify-between gap-3 mb-3">
          <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
            {{ t('harnessLimitsTitle') }}
          </div>
          <el-button type="primary" size="small" @click="saveAll">
            {{ t('harnessSaveBtn') }}
          </el-button>
        </div>

        <el-form label-position="top" size="small">
          <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
            <el-form-item :label="t('harnessHitlModeLabel')">
              <el-select v-model="local.hitl_mode" class="w-full">
                <el-option value="smart" label="smart" />
                <el-option value="strict" label="strict" />
                <el-option value="deception" label="deception" />
              </el-select>
            </el-form-item>
            <el-form-item :label="t('harnessSandboxModeLabel')">
              <el-select v-model="local.sandbox_mode" class="w-full">
                <el-option value="workspace-write" label="workspace-write" />
                <el-option value="read-only" label="read-only" />
                <el-option value="strict-isolated" label="strict-isolated" />
              </el-select>
            </el-form-item>
            <el-form-item :label="t('expertsMaxItersLabel')">
              <el-input-number v-model="local.runtime_limits.max_iters" :min="1" :max="200" class="!w-full" />
            </el-form-item>
            <el-form-item :label="t('harnessMaxInputTokensLabel')">
              <el-input-number v-model="local.runtime_limits.max_input_tokens" :min="4096" :max="2000000" :step="4096" class="!w-full" />
            </el-form-item>
          </div>

          <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
            <el-form-item :label="t('expertsTempLabel')">
              <el-input-number v-model="local.runtime_limits.temperature" :min="0" :max="2" :step="0.1" class="!w-full" />
            </el-form-item>
            <el-form-item :label="t('harnessTopPLabel')">
              <el-input-number v-model="local.runtime_limits.top_p" :min="0.1" :max="1" :step="0.05" class="!w-full" />
            </el-form-item>
            <el-form-item :label="t('harnessMaxTokensLabel')">
              <el-input-number v-model="local.runtime_limits.max_tokens" :min="256" :max="128000" :step="512" class="!w-full" />
            </el-form-item>
            <el-form-item :label="t('harnessLoopGuardLabel')">
              <div class="flex items-center gap-2 w-full">
                <el-switch v-model="local.runtime_limits.tool_call_limit_enabled" size="small" />
                <el-input-number v-model="local.runtime_limits.tool_call_run_limit" :min="1" :max="200" class="flex-1" />
              </div>
            </el-form-item>
          </div>

          <div class="grid grid-cols-2 gap-3">
            <el-form-item :label="t('harnessModelRetryLabel')">
              <div class="flex items-center gap-2 w-full">
                <el-switch v-model="local.runtime_limits.model_retry.enabled" size="small" />
                <el-input-number v-model="local.runtime_limits.model_retry.max_retries" :min="0" :max="10" class="flex-1" />
              </div>
            </el-form-item>
            <el-form-item :label="t('harnessToolRetryLabel')">
              <div class="flex items-center gap-2 w-full">
                <el-switch v-model="local.runtime_limits.tool_retry.enabled" size="small" />
                <el-input-number v-model="local.runtime_limits.tool_retry.max_retries" :min="0" :max="10" class="flex-1" />
              </div>
            </el-form-item>
          </div>
        </el-form>
      </el-card>

      <el-card shadow="never" class="soc-card xl:col-span-4">
        <div class="text-[14px] font-semibold mb-3" style="color: var(--text-primary)">
          {{ t('harnessCompactionTitle') }}
        </div>
        <el-form label-position="top" size="small" class="space-y-2">
          <div class="flex items-center justify-between">
            <span class="text-[12.5px]" style="color: var(--text-secondary)">{{ t('harnessCompactionEnableLabel') }}</span>
            <el-switch v-model="local.compaction.enabled" />
          </div>
          <el-form-item :label="`${t('harnessCompactionRatioLabel')} (${ratioPercent}%)`">
            <el-slider v-model="ratioPercent" :min="50" :max="95" :step="1" />
          </el-form-item>
          <el-form-item :label="t('harnessKeepTurnsLabel')">
            <el-input-number v-model="local.compaction.keep_recent_turns" :min="1" :max="50" class="!w-full" />
          </el-form-item>
          <div class="flex items-center justify-between">
            <span class="text-[12.5px]" style="color: var(--text-secondary)">{{ t('harnessAutoSummarizeLabel') }}</span>
            <el-switch v-model="local.compaction.auto_summarize" />
          </div>
        </el-form>
      </el-card>
    </div>

    <!-- Bottom Row: Tool Guard Rules + Live Dry-Run -->
    <div class="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
      <el-card shadow="never" class="soc-card xl:col-span-7">
        <div class="flex items-center justify-between gap-2 flex-wrap mb-3">
          <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
            {{ t('harnessGuardsTitle') }} ({{ local.tool_guard_rules.length }})
          </div>
          <div class="flex items-center gap-2">
            <el-button size="small" :icon="Refresh" @click="emit('resetGuards')">
              {{ t('harnessResetGuardsBtn') }}
            </el-button>
            <el-button size="small" type="primary" plain :icon="Plus" @click="openAddRule">
              {{ t('harnessAddRuleBtn') }}
            </el-button>
          </div>
        </div>

        <el-table :data="local.tool_guard_rules" size="small" style="width: 100%">
          <el-table-column prop="id" label="ID" width="82">
            <template #default="{ row }">
              <span class="font-mono-tech">{{ row.id }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="name" :label="t('expertsNameLabel')" min-width="150" show-overflow-tooltip />
          <el-table-column :label="t('harnessRulePatternLabel')" min-width="120" show-overflow-tooltip>
            <template #default="{ row }">
              <code class="font-mono-tech text-[11.5px]">{{ row.pattern }}</code>
            </template>
          </el-table-column>
          <el-table-column :label="t('harnessRuleActionLabel')" width="96">
            <template #default="{ row }">
              <el-tag
                size="small"
                effect="light"
                :type="row.action === 'block' ? 'danger' : row.action === 'confirm' ? 'warning' : 'success'"
              >
                {{ row.action }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="" width="60" align="right">
            <template #default="{ row }">
              <el-switch v-model="row.enabled" size="small" @change="saveAll" />
            </template>
          </el-table-column>
        </el-table>
      </el-card>

      <el-card shadow="never" class="soc-card xl:col-span-5">
        <div class="flex items-center justify-between gap-2 mb-3">
          <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
            {{ t('harnessDryRunTitle') }}
          </div>
          <el-tag v-if="lastTrace" size="small" :type="outcomeTagType(lastTrace.outcome)">
            {{ outcomeLabel(lastTrace.outcome) }}
          </el-tag>
        </div>

        <el-form label-position="top" size="small" class="space-y-1">
          <div class="grid grid-cols-3 gap-2">
            <el-form-item :label="t('harnessDryRunToolLabel')">
              <el-input v-model="sim.tool_name" class="font-mono-tech" />
            </el-form-item>
            <el-form-item :label="t('harnessDryRunRepeatsLabel')">
              <el-input-number v-model="sim.consecutive_calls" :min="1" :max="100" class="!w-full" />
            </el-form-item>
            <el-form-item :label="t('harnessDryRunTokensLabel')">
              <el-input-number v-model="sim.estimated_input_tokens" :min="0" :max="2000000" :step="5000" class="!w-full" />
            </el-form-item>
          </div>
          <el-form-item :label="t('harnessDryRunCmdLabel')">
            <el-input v-model="sim.command_or_args" class="font-mono-tech" />
          </el-form-item>
          <el-button type="primary" class="w-full" :icon="VideoPlay" @click="emit('dryRun', { ...sim })">
            {{ t('harnessDryRunRunBtn') }}
          </el-button>
        </el-form>

        <div v-if="lastTrace" class="mt-4 pt-3 hairline-t">
          <el-timeline>
            <el-timeline-item
              v-for="step in lastTrace.steps"
              :key="step.middleware"
              :type="stepType(step.status)"
              :timestamp="`${step.latency_us}µs`"
              placement="top"
            >
              <div class="text-[12px] font-semibold" style="color: var(--text-primary)">
                {{ step.middleware }}
              </div>
              <div class="text-[11.5px]" style="color: var(--text-secondary)">
                {{ step.detail }}
              </div>
            </el-timeline-item>
          </el-timeline>
        </div>

        <div v-if="traces.length" class="mt-3 pt-3 hairline-t">
          <div class="text-[12px] font-semibold mb-2" style="color: var(--text-muted)">
            {{ t('harnessTracesTitle') }} ({{ traces.length }})
          </div>
          <div class="space-y-1.5 max-h-36 overflow-y-auto soc-scroll">
            <div
              v-for="tr in traces.slice(0, 6)"
              :key="tr.trace_id"
              class="flex items-center justify-between text-[11.5px] px-2 py-1 rounded"
              style="background-color: var(--bg-subtle)"
            >
              <span class="font-mono-tech truncate" style="color: var(--text-secondary)">
                {{ tr.blocked_by_rule || tr.trace_id }}
              </span>
              <div class="flex items-center gap-2 shrink-0">
                <el-tag size="small" :type="outcomeTagType(tr.outcome)">
                  {{ outcomeLabel(tr.outcome) }}
                </el-tag>
                <span class="tabular-nums" style="color: var(--text-muted)">
                  {{ formatTime(tr.created_at_ms) }}
                </span>
              </div>
            </div>
          </div>
        </div>
      </el-card>
    </div>

    <el-dialog v-model="addRuleOpen" :title="t('harnessAddRuleBtn')" width="440px">
      <el-form label-position="top" size="small">
        <el-form-item :label="t('expertsNameLabel')">
          <el-input v-model="newRule.name" />
        </el-form-item>
        <el-form-item :label="t('harnessRulePatternLabel')">
          <el-input v-model="newRule.pattern" class="font-mono-tech" />
        </el-form-item>
        <el-form-item :label="t('harnessRuleActionLabel')">
          <el-select v-model="newRule.action" class="w-full">
            <el-option value="block" label="block" />
            <el-option value="confirm" label="confirm" />
            <el-option value="allow" label="allow" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('expertsDescLabel')">
          <el-input v-model="newRule.reason" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="addRuleOpen = false">{{ t('expertsCancelBtn') }}</el-button>
        <el-button type="primary" :disabled="!newRule.name.trim() || !newRule.pattern.trim()" @click="submitRule">
          {{ t('expertsSaveBtn') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>
