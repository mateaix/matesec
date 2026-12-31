<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Delete, Plus } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'
import type { ModelProviderItem, ModelSpecItem } from '../../transport/adapter'

const open = defineModel<boolean>({ default: false })

const props = defineProps<{
  provider: ModelProviderItem | null
  isNew: boolean
}>()

const emit = defineEmits<{
  save: [provider: ModelProviderItem, isNew: boolean]
}>()

const { locale, t } = useI18n()
const drawerDirection = computed(() => (locale.value === 'ar' ? 'ltr' : 'rtl'))

const form = reactive<ModelProviderItem>({
  id: '',
  preset_id: 'custom-openai',
  name: '',
  protocol: 'openai-compatible',
  base_url: '',
  api_key: '',
  enabled: true,
  timeout_ms: 5000,
  models: [],
  health_status: 'unknown',
  last_latency_ms: 0,
  last_checked_ms: 0,
})

const newModelId = ref('')
const newModelName = ref('')
const newModelCtx = ref(65536)
const newModelReasoning = ref(false)

watch(
  () => [open.value, props.provider],
  () => {
    if (!open.value || !props.provider) return
    Object.assign(form, JSON.parse(JSON.stringify(props.provider)))
    newModelId.value = ''
    newModelName.value = ''
    newModelCtx.value = 65536
    newModelReasoning.value = false
  },
  { immediate: true },
)

function addModel() {
  const id = newModelId.value.trim()
  if (!id || form.models.some((m) => m.id === id)) return
  const spec: ModelSpecItem = {
    id,
    display_name: newModelName.value.trim() || id,
    capabilities: newModelReasoning.value ? ['chat', 'tools', 'reasoning'] : ['chat', 'tools'],
    context_window: newModelCtx.value,
    max_output_tokens: 4096,
    supports_reasoning: newModelReasoning.value,
    reasoning_efforts: newModelReasoning.value ? ['low', 'medium', 'high'] : [],
    default_effort: newModelReasoning.value ? 'medium' : undefined,
  }
  form.models.push(spec)
  newModelId.value = ''
  newModelName.value = ''
}

function removeModel(idx: number) {
  form.models.splice(idx, 1)
}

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
        {{ isNew ? t('providerAddPresetBtn') : t('providerConfigBtn') }} — {{ form.name || form.id }}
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

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('providerProtocolLabel')">
          <el-select v-model="form.protocol" class="w-full" :disabled="form.id === 'offline-heuristic'">
            <el-option value="offline" label="offline" />
            <el-option value="ollama" label="ollama" />
            <el-option value="openai-compatible" label="openai-compatible" />
            <el-option value="anthropic" label="anthropic" />
            <el-option value="gemini" label="gemini" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('providerTimeoutLabel')">
          <el-input-number v-model="form.timeout_ms" :min="500" :max="60000" :step="500" class="!w-full" />
        </el-form-item>
      </div>

      <el-form-item :label="t('providerBaseUrlLabel')">
        <el-input v-model="form.base_url" class="font-mono-tech" :disabled="form.id === 'offline-heuristic'" />
      </el-form-item>

      <el-form-item v-if="form.id !== 'offline-heuristic'" :label="t('providerApiKeyLabel')">
        <el-input
          v-model="form.api_key"
          type="password"
          show-password
          :placeholder="t('providerApiKeyKeepHint')"
        />
        <div class="text-[11px] mt-1" style="color: var(--text-muted)">
          {{ t('providerApiKeyKeepHint') }}
        </div>
      </el-form-item>

      <div class="pt-2 hairline-t">
        <div class="text-[13px] font-semibold mb-2" style="color: var(--text-primary)">
          {{ t('providerModelsLabel') }} ({{ form.models.length }})
        </div>

        <div class="space-y-1.5 mb-3 max-h-48 overflow-y-auto soc-scroll">
          <div
            v-for="(m, idx) in form.models"
            :key="m.id"
            class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md border"
            style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
          >
            <div class="min-w-0">
              <div class="text-[12px] font-mono-tech truncate" style="color: var(--text-primary)">
                {{ m.id }}
              </div>
              <div class="text-[11px]" style="color: var(--text-muted)">
                {{ Math.round(m.context_window / 1000) }}K ctx
                <span v-if="m.supports_reasoning"> · reasoning</span>
              </div>
            </div>
            <el-button
              v-if="form.id !== 'offline-heuristic'"
              text
              type="danger"
              size="small"
              :icon="Delete"
              @click="removeModel(idx)"
            />
          </div>
        </div>

        <div v-if="form.id !== 'offline-heuristic'" class="grid grid-cols-12 gap-2 items-center">
          <el-input v-model="newModelId" placeholder="model-id" size="small" class="col-span-5 font-mono-tech" />
          <el-input v-model="newModelName" placeholder="Display Name" size="small" class="col-span-4" />
          <el-checkbox v-model="newModelReasoning" size="small" class="col-span-1" />
          <el-button size="small" type="primary" plain :icon="Plus" class="col-span-2" @click="addModel">
            {{ t('providerAddModelBtn') }}
          </el-button>
        </div>
      </div>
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
