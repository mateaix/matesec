<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import { useI18n } from '../../i18n'
import type { ModelProviderItem, SecurityExpertItem } from '../../transport/adapter'

const open = defineModel<boolean>({ default: false })

const props = defineProps<{
  expert: SecurityExpertItem | null
  isNew: boolean
  providers: ModelProviderItem[]
}>()

const emit = defineEmits<{
  save: [expert: SecurityExpertItem, isNew: boolean]
}>()

const { locale, t } = useI18n()
const drawerDirection = computed(() => (locale.value === 'ar' ? 'ltr' : 'rtl'))

const SKILL_OPTIONS = ['threat-hunt', 'ioc-extract', 'posture-audit', 'auto-harden']
const EFFORT_OPTIONS = ['low', 'medium', 'high']
const COLORS = ['#2563eb', '#d97706', '#059669', '#7c3aed', '#0284c7', '#dc2626']

const form = reactive<SecurityExpertItem>({
  id: '',
  name: '',
  role: '',
  defense_mode: 'active',
  hitl_policy: 'smart',
  dlp_enabled: true,
  description: '',
  enabled_skills: ['threat-hunt', 'posture-audit'],
  builtin: false,
  enabled: true,
  avatar_color: '#2563eb',
  system_prompt: '',
  model_profile: 'slot:primary',
  reasoning_effort: 'medium',
  temperature: 0.2,
  max_iters: 32,
  tool_call_run_limit: 40,
  allowed_tools: ['read_file', 'search'],
  mcp_servers: [],
  tags: [],
  updated_at_ms: 0,
})

const modelOptions = computed(() => {
  const opts = [
    { value: 'slot:primary', label: `${t('poolPrimaryLabel')} (slot:primary)` },
    { value: 'slot:fast', label: `${t('poolFastLabel')} (slot:fast)` },
  ]
  for (const p of props.providers) {
    if (!p.enabled) continue
    for (const m of p.models) {
      opts.push({
        value: `${p.id}/${m.id}`,
        label: `${p.name} — ${m.display_name || m.id}`,
      })
    }
  }
  return opts
})

watch(
  () => [open.value, props.expert],
  () => {
    if (!open.value) return
    if (props.expert) {
      Object.assign(form, JSON.parse(JSON.stringify(props.expert)))
    } else {
      Object.assign(form, {
        id: `custom-${Date.now() % 10000}`,
        name: '',
        role: 'AI Gateway Security Analyst',
        defense_mode: 'active',
        hitl_policy: 'smart',
        dlp_enabled: true,
        description: '',
        enabled_skills: ['threat-hunt', 'posture-audit'],
        builtin: false,
        enabled: true,
        avatar_color: COLORS[Math.floor(Math.random() * COLORS.length)],
        system_prompt: 'Protect enterprise AI agents and MCP gateways with least privilege.',
        model_profile: 'slot:primary',
        reasoning_effort: 'medium',
        temperature: 0.2,
        max_iters: 32,
        tool_call_run_limit: 40,
        allowed_tools: ['read_file', 'search', 'threat_hunt'],
        mcp_servers: ['matesec-gateway'],
        tags: ['custom'],
        updated_at_ms: 0,
      })
    }
  },
  { immediate: true },
)

function handleSave() {
  if (!form.id.trim() || !form.name.trim()) return
  emit('save', JSON.parse(JSON.stringify(form)), props.isNew)
}
</script>

<template>
  <el-drawer
    v-model="open"
    :direction="drawerDirection"
    size="520px"
    append-to-body
    class="soc-inspector-drawer"
  >
    <template #header>
      <div class="text-[15px] font-semibold" style="color: var(--text-primary)">
        {{ isNew ? t('expertsCreateTitle') : t('expertsEditTitle') }}
      </div>
    </template>

    <el-form label-position="top" size="small" class="space-y-1">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('expertsIdLabel')">
          <el-input v-model="form.id" :disabled="!isNew" class="font-mono-tech" />
        </el-form-item>
        <el-form-item :label="t('expertsNameLabel')">
          <el-input v-model="form.name" />
        </el-form-item>
      </div>

      <el-form-item :label="t('expertsRoleLabel')">
        <el-input v-model="form.role" />
      </el-form-item>

      <el-form-item :label="t('expertsDescLabel')">
        <el-input v-model="form.description" type="textarea" :rows="2" />
      </el-form-item>

      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <el-form-item :label="t('expertsDefenseModeLabel')">
          <el-select v-model="form.defense_mode" class="w-full">
            <el-option value="active" :label="t('modeActive')" />
            <el-option value="monitor" :label="t('modeMonitor')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('expertsHitlLabel')">
          <el-select v-model="form.hitl_policy" class="w-full">
            <el-option value="smart" label="smart" />
            <el-option value="strict" label="strict" />
            <el-option value="deception" label="deception" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('expertsDlpLabel')">
          <el-switch v-model="form.dlp_enabled" />
        </el-form-item>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('expertsModelLabel')">
          <el-select v-model="form.model_profile" class="w-full" filterable>
            <el-option
              v-for="opt in modelOptions"
              :key="opt.value"
              :value="opt.value"
              :label="opt.label"
            />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('expertsEffortLabel')">
          <el-select v-model="form.reasoning_effort" class="w-full">
            <el-option v-for="ef in EFFORT_OPTIONS" :key="ef" :value="ef" :label="ef" />
          </el-select>
        </el-form-item>
      </div>

      <div class="grid grid-cols-3 gap-3">
        <el-form-item :label="t('expertsTempLabel')">
          <el-input-number v-model="form.temperature" :min="0" :max="2" :step="0.1" class="!w-full" />
        </el-form-item>
        <el-form-item :label="t('expertsMaxItersLabel')">
          <el-input-number v-model="form.max_iters" :min="1" :max="200" class="!w-full" />
        </el-form-item>
        <el-form-item :label="t('expertsRunLimitLabel')">
          <el-input-number v-model="form.tool_call_run_limit" :min="1" :max="200" class="!w-full" />
        </el-form-item>
      </div>

      <el-form-item :label="t('expertsSkillsLabel')">
        <el-select v-model="form.enabled_skills" multiple class="w-full">
          <el-option v-for="sk in SKILL_OPTIONS" :key="sk" :value="sk" :label="sk" />
        </el-select>
      </el-form-item>

      <el-form-item :label="t('expertsPromptLabel')">
        <el-input v-model="form.system_prompt" type="textarea" :rows="4" />
      </el-form-item>
    </el-form>

    <template #footer>
      <div class="flex items-center justify-end gap-2 w-full">
        <el-button @click="open = false">{{ t('expertsCancelBtn') }}</el-button>
        <el-button type="primary" :disabled="!form.id.trim() || !form.name.trim()" @click="handleSave">
          {{ t('expertsSaveBtn') }}
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>
