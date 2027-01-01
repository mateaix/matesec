<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Check, Delete, Link, Plus, Refresh } from '@element-plus/icons-vue'
import BrandLogoBadge from '../common/BrandLogoBadge.vue'
import { getProviderLogo } from '../../assets/providers'
import { useI18n } from '../../i18n'
import {
  DUAL_REGION_ENDPOINTS,
  getLocalizedPresetDescription,
  pickRecommendedModels,
  type ProviderSaveOptions,
} from '../../utils/providerScenario'
import type { ModelProviderItem, ModelSpecItem, ProviderPresetItem } from '../../transport/adapter'

const open = defineModel<boolean>({ default: false })

const props = defineProps<{
  provider: ModelProviderItem | null
  preset?: ProviderPresetItem | null
  isNew: boolean
}>()

const emit = defineEmits<{
  save: [provider: ModelProviderItem, isNew: boolean, options: ProviderSaveOptions]
  fetchModels: [id: string]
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

const autoSetPrimary = ref(true)
const autoSetFast = ref(true)
const keepOfflineFallback = ref(true)

const isOffline = computed(() => form.id === 'offline-heuristic')
const recommended = computed(() => pickRecommendedModels(form.models))

const keyPlaceholder = computed(() => {
  const prefix = props.preset?.api_key_prefix?.trim()
  if (prefix) return `${prefix}...`
  return t('providerApiKeyKeepHint')
})

const dualRegion = computed(() => {
  const key = form.preset_id || props.preset?.id || form.id
  return DUAL_REGION_ENDPOINTS[key] ?? null
})

const selectedStation = computed<'cn' | 'intl'>({
  get() {
    if (!dualRegion.value) return 'cn'
    return form.base_url.trim() === dualRegion.value.intlUrl ? 'intl' : 'cn'
  },
  set(val) {
    if (!dualRegion.value) return
    form.base_url = val === 'intl' ? dualRegion.value.intlUrl : dualRegion.value.cnUrl
  },
})

const stationOptions = computed(() => [
  { value: 'cn', label: t('providerEndpointCn') },
  { value: 'intl', label: t('providerEndpointIntl') },
])

const keyFormatMatched = computed(() => {
  const prefix = props.preset?.api_key_prefix?.trim()
  const val = form.api_key.trim()
  if (!prefix || !val || val.includes('••••')) return false
  return val.startsWith(prefix)
})

const presetDesc = computed(() =>
  props.preset ? getLocalizedPresetDescription(props.preset, locale.value) : '',
)

watch(
  () => [open.value, props.provider],
  () => {
    if (!open.value || !props.provider) return
    Object.assign(form, JSON.parse(JSON.stringify(props.provider)))
    newModelId.value = ''
    newModelName.value = ''
    newModelCtx.value = 65536
    newModelReasoning.value = false
    autoSetPrimary.value = props.isNew
    autoSetFast.value = props.isNew
    keepOfflineFallback.value = true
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

function handleSave(probeAfterSave: boolean) {
  if (!form.id.trim() || !form.name.trim()) return
  const payload: ModelProviderItem = JSON.parse(JSON.stringify(form))
  payload.id = payload.id.trim()
  payload.name = payload.name.trim()
  payload.base_url = payload.base_url.trim()
  payload.api_key = payload.api_key.trim()
  emit('save', payload, props.isNew, {
    probeAfterSave: !isOffline.value && probeAfterSave,
    autoSetPrimary: !isOffline.value && autoSetPrimary.value,
    autoSetFast: !isOffline.value && autoSetFast.value,
    keepOfflineFallback: keepOfflineFallback.value,
  })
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
      <div class="flex items-center gap-2.5 min-w-0">
        <BrandLogoBadge
          :src="getProviderLogo(form.preset_id || form.id)"
          :name="form.name || form.id"
          :is-matesec="isOffline"
          size="md"
        />
        <div class="min-w-0">
          <div class="text-[15px] font-semibold truncate" style="color: var(--text-primary)">
            {{ isNew ? t('providerAddPresetBtn') : t('providerConfigBtn') }} — {{ form.name || form.id }}
          </div>
          <div v-if="presetDesc" class="text-[11.5px] mt-0.5 line-clamp-1" style="color: var(--text-muted)">
            {{ presetDesc }}
          </div>
        </div>
      </div>
    </template>

    <el-alert
      v-if="isNew && !isOffline"
      type="info"
      :closable="false"
      show-icon
      class="!mb-3 !py-2"
    >
      <template #default>
        <span class="text-[11.5px] leading-snug">{{ t('providerOnboardGuide') }}</span>
      </template>
    </el-alert>

    <el-form label-position="top" size="small" class="space-y-1">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('providerIdLabel')">
          <el-input v-model="form.id" :disabled="!isNew" class="font-mono-tech" />
        </el-form-item>
        <el-form-item :label="t('providerNameLabel')">
          <el-input v-model="form.name" />
        </el-form-item>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('providerProtocolLabel')">
          <el-select v-model="form.protocol" class="w-full" :disabled="isOffline">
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

      <el-form-item v-if="dualRegion" :label="t('providerEndpointRegionLabel')">
        <div class="w-full space-y-1.5">
          <div class="overflow-x-auto max-w-full">
            <el-segmented
              v-model="selectedStation"
              :options="stationOptions"
              size="small"
              class="soc-region-segmented"
            />
          </div>
          <div class="text-[11px]" style="color: var(--text-muted)">
            {{ t('providerEndpointHint') }}
          </div>
        </div>
      </el-form-item>

      <el-form-item :label="t('providerBaseUrlLabel')">
        <el-input v-model="form.base_url" class="font-mono-tech" :disabled="isOffline" />
      </el-form-item>

      <el-form-item v-if="!isOffline">
        <template #label>
          <div class="flex items-center justify-between gap-2 w-full">
            <span>{{ t('providerApiKeyLabel') }}</span>
            <a
              v-if="preset?.docs_url"
              :href="preset.docs_url"
              target="_blank"
              rel="noopener noreferrer"
              class="text-[11px] inline-flex items-center gap-1 hover:underline font-normal"
              style="color: var(--accent)"
            >
              <el-icon :size="11"><Link /></el-icon>
              <span>{{ t('providerDocsLink') }}</span>
            </a>
          </div>
        </template>
        <el-input
          v-model="form.api_key"
          type="password"
          show-password
          :placeholder="keyPlaceholder"
        />
        <div class="text-[11px] mt-1 flex items-center gap-2 flex-wrap" style="color: var(--text-muted)">
          <span>{{ t('providerApiKeyKeepHint') }}</span>
          <span v-if="preset?.api_key_prefix" class="font-mono-tech">
            {{ t('providerKeyPrefixHint', { prefix: preset.api_key_prefix }) }}
          </span>
          <el-tag v-if="keyFormatMatched" size="small" type="success" effect="light">
            <el-icon class="me-0.5"><Check /></el-icon>
            {{ t('providerKeyPrefixOk') }}
          </el-tag>
        </div>
      </el-form-item>

      <!-- Auto-activate & safe fallback -->
      <div
        v-if="!isOffline && form.models.length"
        class="p-3 rounded-lg border space-y-1.5 mb-2"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="text-[12px] font-semibold" style="color: var(--text-primary)">
          {{ t('providerQuickSetupTitle') }}
        </div>
        <div class="flex flex-col gap-1">
          <el-checkbox v-model="autoSetPrimary" size="small">
            <span>{{ t('providerAutoSetPrimary') }}</span>
            <span v-if="recommended.primary" class="ms-1.5 font-mono-tech text-[11px]" style="color: var(--text-muted)">
              ({{ recommended.primary.id }})
            </span>
          </el-checkbox>
          <el-checkbox v-model="autoSetFast" size="small">
            <span>{{ t('providerAutoSetFast') }}</span>
            <span v-if="recommended.fast" class="ms-1.5 font-mono-tech text-[11px]" style="color: var(--text-muted)">
              ({{ recommended.fast.id }})
            </span>
          </el-checkbox>
          <el-checkbox v-model="keepOfflineFallback" size="small">
            <span>{{ t('providerKeepOfflineFallback') }}</span>
          </el-checkbox>
        </div>
      </div>

      <div class="pt-2 hairline-t">
        <div class="flex items-center justify-between gap-2 mb-2">
          <div class="text-[13px] font-semibold" style="color: var(--text-primary)">
            {{ t('providerModelsLabel') }} ({{ form.models.length }})
          </div>
          <el-button
            v-if="!isNew && !isOffline"
            size="small"
            plain
            :icon="Refresh"
            @click="emit('fetchModels', form.id)"
          >
            {{ t('providerFetchModelsBtn') }}
          </el-button>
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
                <span v-if="m.supports_reasoning"> · {{ t('providerTagReasoning') }}</span>
                <span v-if="m.capabilities?.includes('embedding')"> · {{ t('providerTagEmbedding') }}</span>
              </div>
            </div>
            <el-button
              v-if="!isOffline"
              text
              type="danger"
              size="small"
              :icon="Delete"
              @click="removeModel(idx)"
            />
          </div>
        </div>

        <div v-if="!isOffline" class="grid grid-cols-12 gap-2 items-center">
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
      <div class="flex items-center justify-end gap-2 w-full flex-wrap">
        <el-button @click="open = false">{{ t('expertsCancelBtn') }}</el-button>
        <el-button
          v-if="!isOffline"
          plain
          :disabled="!form.id.trim() || !form.name.trim()"
          @click="handleSave(false)"
        >
          {{ t('expertsSaveBtn') }}
        </el-button>
        <el-button
          type="primary"
          :disabled="!form.id.trim() || !form.name.trim()"
          @click="handleSave(!isOffline)"
        >
          {{ isOffline ? t('expertsSaveBtn') : t('providerSaveAndTestBtn') }}
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>
