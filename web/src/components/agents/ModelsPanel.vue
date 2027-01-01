<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Connection, Check, Delete, Link, Plus, Refresh, Search, Setting } from '@element-plus/icons-vue'
import BrandLogoBadge from '../common/BrandLogoBadge.vue'
import { getProviderLogo } from '../../assets/providers'
import ProviderEditorDrawer from './ProviderEditorDrawer.vue'
import { useI18n } from '../../i18n'
import {
  DUAL_REGION_ENDPOINTS,
  getLocalizedPresetDescription,
  SCENARIO_PRESETS,
  type ProviderSaveOptions,
  type ScenarioPreset,
} from '../../utils/providerScenario'
import type {
  ActiveModelPoolItem,
  ModelProviderItem,
  ProviderPresetItem,
} from '../../transport/adapter'

const props = defineProps<{
  presets: ProviderPresetItem[]
  providers: ModelProviderItem[]
  pool: ActiveModelPoolItem
}>()

const emit = defineEmits<{
  saveProvider: [provider: ModelProviderItem, isNew: boolean, options?: ProviderSaveOptions]
  deleteProvider: [id: string]
  probeProvider: [id: string]
  fetchModels: [id: string]
  savePool: [pool: ActiveModelPoolItem]
}>()

const { locale, t } = useI18n()

const drawerOpen = ref(false)
const editingProvider = ref<ModelProviderItem | null>(null)
const editingPreset = ref<ProviderPresetItem | null>(null)
const isNewProvider = ref(false)

const regionFilter = ref<'all' | 'cn' | 'global' | 'local'>('all')
const capFilter = ref<'all' | 'reasoning' | 'embedding' | 'no-key' | 'dual'>('all')
const activeScenario = ref<ScenarioPreset['id'] | null>(null)
const query = ref('')

const primaryKey = ref('')
const fastKey = ref('')
const embedKey = ref('')
const fallbackKeys = ref<string[]>([])

const quickPresets = computed(() => props.presets.filter((x) => x.id !== 'offline-heuristic'))

const connectedProviderMap = computed(() => {
  const map = new Map<string, ModelProviderItem>()
  for (const p of props.providers) {
    map.set(p.id, p)
    if (p.preset_id && !map.has(p.preset_id)) map.set(p.preset_id, p)
  }
  return map
})

function presetRegion(p: ProviderPresetItem): string {
  if (p.region) return p.region
  if (p.category === 'local' || p.category === 'custom') return 'local'
  return 'global'
}

const cnCount = computed(() => quickPresets.value.filter((p) => presetRegion(p) === 'cn').length)
const globalCount = computed(() => quickPresets.value.filter((p) => presetRegion(p) === 'global').length)
const localCount = computed(() => quickPresets.value.filter((p) => presetRegion(p) === 'local').length)

const regionOptions = computed(() => [
  { value: 'all', label: `${t('providerRegionAll')} (${quickPresets.value.length})` },
  { value: 'cn', label: `${t('providerRegionCn')} (${cnCount.value})` },
  { value: 'global', label: `${t('providerRegionGlobal')} (${globalCount.value})` },
  { value: 'local', label: `${t('providerRegionLocal')} (${localCount.value})` },
])

function selectScenario(sc: ScenarioPreset) {
  if (activeScenario.value === sc.id) {
    activeScenario.value = null
    return
  }
  activeScenario.value = sc.id
  regionFilter.value = 'all'
}

function onRegionChange(val: string | number | boolean) {
  regionFilter.value = String(val) as 'all' | 'cn' | 'global' | 'local'
  activeScenario.value = null
}

function scenarioTitle(id: ScenarioPreset['id']): string {
  if (id === 'intranet') return t('scenarioIntranetTitle')
  if (id === 'cn-value') return t('scenarioCnValueTitle')
  if (id === 'cn-enterprise') return t('scenarioCnEnterpriseTitle')
  return t('scenarioMultiModelTitle')
}

function scenarioDesc(id: ScenarioPreset['id']): string {
  if (id === 'intranet') return t('scenarioIntranetDesc')
  if (id === 'cn-value') return t('scenarioCnValueDesc')
  if (id === 'cn-enterprise') return t('scenarioCnEnterpriseDesc')
  return t('scenarioMultiModelDesc')
}

const capOptions = computed(() => [
  { value: 'all', label: t('providerCapAll') },
  { value: 'reasoning', label: t('providerTagReasoning') },
  { value: 'embedding', label: t('providerTagEmbedding') },
  { value: 'no-key', label: t('providerTagNoKey') },
  { value: 'dual', label: t('providerDualRegionTag') },
])

function isDualRegion(id: string): boolean {
  return Boolean(DUAL_REGION_ENDPOINTS[id])
}

const filteredPresets = computed(() => {
  const q = query.value.trim().toLowerCase()
  const scenario = activeScenario.value
    ? SCENARIO_PRESETS.find((s) => s.id === activeScenario.value) ?? null
    : null
  return quickPresets.value.filter((p) => {
    if (scenario && !scenario.providerIds.includes(p.id)) return false
    const reg = presetRegion(p)
    if (!scenario && regionFilter.value !== 'all' && reg !== regionFilter.value) return false
    if (capFilter.value === 'reasoning' && !hasCapability(p, 'reasoning')) return false
    if (capFilter.value === 'embedding' && !hasCapability(p, 'embedding')) return false
    if (capFilter.value === 'no-key' && p.requires_api_key) return false
    if (capFilter.value === 'dual' && !isDualRegion(p.id)) return false
    if (!q) return true
    const locDesc = getLocalizedPresetDescription(p, locale.value).toLowerCase()
    return (
      p.id.toLowerCase().includes(q) ||
      p.name.toLowerCase().includes(q) ||
      p.protocol.toLowerCase().includes(q) ||
      p.description.toLowerCase().includes(q) ||
      locDesc.includes(q) ||
      p.models.some((m) => m.id.toLowerCase().includes(q) || m.display_name.toLowerCase().includes(q))
    )
  })
})

function findPresetForProvider(p: ModelProviderItem): ProviderPresetItem | null {
  return props.presets.find((x) => x.id === p.preset_id || x.id === p.id) ?? null
}

function regionTagType(region: string): 'warning' | 'primary' | 'success' {
  if (region === 'cn') return 'warning'
  if (region === 'global') return 'primary'
  return 'success'
}

function regionLabel(region: string): string {
  if (region === 'cn') return t('providerRegionCn')
  if (region === 'global') return t('providerRegionGlobal')
  return t('providerRegionLocal')
}

function hasCapability(p: ProviderPresetItem, cap: string): boolean {
  return p.tags?.includes(cap) || p.models.some((m) => m.capabilities?.includes(cap))
}

function isPrimaryProvider(id: string): boolean {
  return props.pool.primary?.provider_id === id
}

function isFastProvider(id: string): boolean {
  return props.pool.fast?.provider_id === id
}

function isFallbackProvider(id: string): boolean {
  return (props.pool.fallback_chain ?? []).some((r) => r.provider_id === id)
}

const routingSummaryText = computed(() =>
  t('providerRoutingSummary', {
    primary: props.pool.primary?.model_id || '-',
    fast: props.pool.fast?.model_id || '-',
    fallback: props.pool.fallback_chain?.[0]?.model_id || '-',
  }),
)

const allModelChoices = computed(() => {
  const out: { value: string; label: string; isEmbed: boolean }[] = []
  for (const p of props.providers) {
    if (!p.enabled) continue
    for (const m of p.models) {
      const isEmbed = Boolean(m.capabilities?.includes('embedding'))
      out.push({
        value: `${p.id}::${m.id}`,
        label: `${p.name} / ${m.display_name || m.id}`,
        isEmbed,
      })
    }
  }
  return out
})

const embedModelChoices = computed(() =>
  [...allModelChoices.value]
    .sort((a, b) => Number(b.isEmbed) - Number(a.isEmbed))
    .map((c) => ({
      value: c.value,
      label: c.isEmbed ? `[${t('providerTagEmbedding')}] ${c.label}` : c.label,
    })),
)

function toKey(providerId?: string, modelId?: string) {
  return providerId && modelId ? `${providerId}::${modelId}` : ''
}

function fromKey(key: string) {
  const [provider_id, ...rest] = key.split('::')
  return { provider_id: provider_id || 'offline-heuristic', model_id: rest.join('::') || 'matesec-l3-guard' }
}

watch(
  () => props.pool,
  (p) => {
    primaryKey.value = toKey(p.primary?.provider_id, p.primary?.model_id)
    fastKey.value = toKey(p.fast?.provider_id, p.fast?.model_id)
    embedKey.value = toKey(p.embedding?.provider_id, p.embedding?.model_id)
    fallbackKeys.value = (p.fallback_chain ?? []).map((r) => toKey(r.provider_id, r.model_id))
  },
  { immediate: true, deep: true },
)

function savePool() {
  emit('savePool', {
    primary: fromKey(primaryKey.value),
    fast: fromKey(fastKey.value),
    embedding: embedKey.value ? fromKey(embedKey.value) : undefined,
    fallback_chain: fallbackKeys.value.filter(Boolean).map(fromKey),
  })
}

function healthType(status: string): 'success' | 'danger' | 'warning' | 'info' {
  if (status === 'healthy') return 'success'
  if (status === 'offline') return 'danger'
  if (status === 'degraded') return 'warning'
  return 'info'
}

function healthLabel(status: string): string {
  if (status === 'healthy') return t('healthHealthy')
  if (status === 'offline') return t('healthOffline')
  if (status === 'degraded') return t('healthDegraded')
  return t('healthUnknown')
}

function openFromPreset(preset: ProviderPresetItem) {
  const existing = connectedProviderMap.value.get(preset.id)
  if (existing) {
    openEditProvider(existing)
    return
  }
  editingPreset.value = preset
  editingProvider.value = {
    id: preset.id === 'custom-openai' ? `custom-${Date.now() % 1000}` : preset.id,
    preset_id: preset.id,
    name: preset.name,
    protocol: preset.protocol,
    base_url: preset.default_base_url,
    api_key: '',
    enabled: true,
    timeout_ms: 5000,
    models: JSON.parse(JSON.stringify(preset.models)),
    health_status: 'unknown',
    last_latency_ms: 0,
    last_checked_ms: 0,
  }
  isNewProvider.value = true
  drawerOpen.value = true
}

function openEditProvider(p: ModelProviderItem) {
  editingPreset.value = findPresetForProvider(p)
  editingProvider.value = p
  isNewProvider.value = false
  drawerOpen.value = true
}

function onSaveProvider(p: ModelProviderItem, isNew: boolean, options: ProviderSaveOptions) {
  emit('saveProvider', p, isNew, options)
  drawerOpen.value = false
}

function toggleProviderEnabled(p: ModelProviderItem, val: boolean) {
  emit('saveProvider', { ...p, enabled: val }, false)
}
</script>

<template>
  <div class="space-y-5">
    <!-- Active Model Pool -->
    <el-card shadow="never" class="soc-card">
      <div class="flex items-start justify-between gap-3 mb-3 flex-wrap">
        <div class="min-w-0">
          <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
            {{ t('poolSectionTitle') }}
          </div>
          <div class="text-[11.5px] mt-0.5 truncate font-mono-tech" style="color: var(--text-muted)">
            {{ routingSummaryText }}
          </div>
        </div>
        <el-button type="primary" size="small" @click="savePool">
          {{ t('poolSaveBtn') }}
        </el-button>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        <div>
          <div class="text-[11.5px] mb-1" style="color: var(--text-muted)">{{ t('poolPrimaryLabel') }}</div>
          <el-select v-model="primaryKey" size="small" class="w-full" filterable>
            <el-option v-for="c in allModelChoices" :key="c.value" :value="c.value" :label="c.label" />
          </el-select>
        </div>
        <div>
          <div class="text-[11.5px] mb-1" style="color: var(--text-muted)">{{ t('poolFastLabel') }}</div>
          <el-select v-model="fastKey" size="small" class="w-full" filterable>
            <el-option v-for="c in allModelChoices" :key="c.value" :value="c.value" :label="c.label" />
          </el-select>
        </div>
        <div>
          <div class="text-[11.5px] mb-1" style="color: var(--text-muted)">{{ t('poolEmbeddingLabel') }}</div>
          <el-select v-model="embedKey" size="small" class="w-full" clearable filterable>
            <el-option v-for="c in embedModelChoices" :key="c.value" :value="c.value" :label="c.label" />
          </el-select>
        </div>
        <div>
          <div class="text-[11.5px] mb-1" style="color: var(--text-muted)">{{ t('poolFallbackLabel') }}</div>
          <el-select v-model="fallbackKeys" size="small" class="w-full" multiple collapse-tags filterable>
            <el-option v-for="c in allModelChoices" :key="c.value" :value="c.value" :label="c.label" />
          </el-select>
        </div>
      </div>
    </el-card>

    <!-- Configured Providers -->
    <div class="space-y-3">
      <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
        {{ t('providersSectionTitle') }} ({{ providers.length }})
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        <el-card
          v-for="p in providers"
          :key="p.id"
          shadow="never"
          class="soc-card !p-0 flex flex-col overflow-hidden"
          :body-style="{ padding: '0', display: 'flex', flexDirection: 'column', height: '100%' }"
        >
          <div class="px-5 pt-4 flex items-start justify-between gap-2">
            <div class="flex items-start gap-2.5 min-w-0">
              <BrandLogoBadge
                :src="getProviderLogo(p.preset_id || p.id)"
                :name="p.name"
                :is-matesec="p.id === 'offline-heuristic'"
                size="md"
                class="mt-0.5"
              />
              <div class="min-w-0">
                <div class="flex items-center gap-1.5 flex-wrap">
                  <span class="text-[14px] font-semibold truncate" style="color: var(--text-primary)">
                    {{ p.name }}
                  </span>
                  <el-tag
                    v-if="findPresetForProvider(p)"
                    size="small"
                    effect="light"
                    :type="regionTagType(presetRegion(findPresetForProvider(p)!))"
                  >
                    {{ regionLabel(presetRegion(findPresetForProvider(p)!)) }}
                  </el-tag>
                  <el-tag size="small" effect="light" :type="healthType(p.health_status)">
                    {{ healthLabel(p.health_status) }}
                  </el-tag>
                </div>
                <div class="text-[11px] font-mono-tech truncate mt-0.5" style="color: var(--text-muted)">
                  {{ p.base_url }}
                </div>
              </div>
            </div>
            <el-switch
              :model-value="p.enabled"
              size="small"
              class="shrink-0"
              :disabled="p.id === 'offline-heuristic'"
              @change="(val: string | number | boolean) => toggleProviderEnabled(p, Boolean(val))"
            />
          </div>

          <div class="px-5 py-3 flex-1 space-y-2">
            <div
              v-if="isPrimaryProvider(p.id) || isFastProvider(p.id) || isFallbackProvider(p.id)"
              class="flex flex-wrap gap-1.5"
            >
              <el-tag v-if="isPrimaryProvider(p.id)" size="small" type="primary" effect="dark">
                {{ t('providerActivePrimaryBadge') }}
              </el-tag>
              <el-tag v-if="isFastProvider(p.id)" size="small" type="warning" effect="light">
                {{ t('providerActiveFastBadge') }}
              </el-tag>
              <el-tag v-if="isFallbackProvider(p.id)" size="small" type="success" effect="plain">
                {{ t('providerActiveFallbackBadge') }}
              </el-tag>
            </div>
            <div class="flex flex-wrap gap-1.5 text-[11.5px]">
              <el-tag size="small" effect="plain" class="font-mono-tech">{{ p.protocol }}</el-tag>
              <el-tag size="small" effect="plain" type="info" class="tabular-nums">{{ p.last_latency_ms }}ms</el-tag>
              <el-tag v-if="p.api_key" size="small" effect="plain" type="success" class="font-mono-tech">
                {{ p.api_key }}
              </el-tag>
            </div>
            <div class="flex flex-wrap gap-1">
              <el-tag
                v-for="m in p.models.slice(0, 4)"
                :key="m.id"
                size="small"
                type="info"
                effect="plain"
                class="font-mono-tech"
              >
                {{ m.id }}
              </el-tag>
              <el-tag
                v-if="p.models.length > 4"
                size="small"
                type="info"
                effect="plain"
                class="tabular-nums"
              >
                +{{ p.models.length - 4 }}
              </el-tag>
            </div>
          </div>

          <div
            class="px-3 py-2 hairline-t flex items-center justify-end gap-1 flex-wrap"
            style="background-color: var(--bg-subtle)"
          >
            <el-button
              v-if="p.id !== 'offline-heuristic'"
              text
              size="small"
              class="!px-1.5 whitespace-nowrap"
              :icon="Refresh"
              @click="emit('fetchModels', p.id)"
            >
              {{ t('providerFetchModelsBtn') }}
            </el-button>
            <el-button
              text
              size="small"
              class="!px-1.5 whitespace-nowrap"
              :icon="Connection"
              @click="emit('probeProvider', p.id)"
            >
              {{ t('providerProbeBtn') }}
            </el-button>
            <el-button
              text
              size="small"
              class="!px-1.5 whitespace-nowrap"
              :icon="Setting"
              @click="openEditProvider(p)"
            >
              {{ t('providerConfigBtn') }}
            </el-button>
            <el-button
              v-if="p.id !== 'offline-heuristic'"
              text
              type="danger"
              size="small"
              class="!px-1.5"
              :icon="Delete"
              @click="emit('deleteProvider', p.id)"
            />
          </div>
        </el-card>
      </div>
    </div>

    <!-- Scenario Quick-Pick Strip -->
    <div class="space-y-2.5">
      <div class="flex items-center justify-between gap-2">
        <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
          {{ t('scenarioSectionTitle') }}
        </div>
        <el-button
          v-if="activeScenario"
          text
          type="primary"
          size="small"
          @click="activeScenario = null"
        >
          {{ t('scenarioClearFilter') }}
        </el-button>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <button
          v-for="sc in SCENARIO_PRESETS"
          :key="sc.id"
          type="button"
          class="text-start rounded-lg px-3.5 py-2.5 border transition-colors cursor-pointer"
          :class="activeScenario === sc.id ? 'soc-card-active' : ''"
          :style="activeScenario === sc.id
            ? { borderColor: 'var(--accent)', backgroundColor: 'var(--accent-soft)' }
            : { borderColor: 'var(--border-hairline)', backgroundColor: 'var(--bg-surface)' }"
          @click="selectScenario(sc)"
        >
          <div class="flex items-center justify-between gap-2">
            <span class="text-[12.5px] font-semibold truncate" style="color: var(--text-primary)">
              {{ scenarioTitle(sc.id) }}
            </span>
            <el-tag size="small" effect="plain" :type="sc.accent" class="tabular-nums shrink-0">
              {{ sc.providerIds.length }}
            </el-tag>
          </div>
          <div class="text-[11px] mt-1 line-clamp-2 leading-snug" style="color: var(--text-secondary)">
            {{ scenarioDesc(sc.id) }}
          </div>
        </button>
      </div>
    </div>

    <!-- Preset Quick-Add Gallery with CN / Global / Local Filter -->
    <div class="space-y-3">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
          {{ t('presetsSectionTitle') }} ({{ filteredPresets.length }})
        </div>
        <div class="flex items-center gap-2 flex-wrap max-w-full">
          <div class="overflow-x-auto max-w-full">
            <el-segmented
              :model-value="regionFilter"
              :options="regionOptions"
              size="small"
              class="soc-region-segmented"
              @change="onRegionChange"
            />
          </div>
          <el-input
            v-model="query"
            size="small"
            clearable
            :prefix-icon="Search"
            :placeholder="t('providerSearchPlaceholder')"
            class="!w-full sm:!w-64"
          />
        </div>
      </div>

      <!-- Switchable Capability / Feature Tag Bar -->
      <div class="flex items-center gap-1.5 flex-wrap">
        <el-check-tag
          v-for="opt in capOptions"
          :key="opt.value"
          :checked="capFilter === opt.value"
          @change="() => { capFilter = opt.value as typeof capFilter }"
        >
          {{ opt.label }}
        </el-check-tag>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
        <el-card
          v-for="preset in filteredPresets"
          :key="preset.id"
          shadow="never"
          class="soc-card !p-0 overflow-hidden cursor-pointer hover:border-[var(--accent)] transition-colors"
          :body-style="{ padding: '0', display: 'flex', flexDirection: 'column', height: '100%' }"
          @click="openFromPreset(preset)"
        >
          <div class="px-4 pt-3.5 flex items-start justify-between gap-2">
            <div class="flex items-center gap-2.5 min-w-0">
              <BrandLogoBadge
                :src="getProviderLogo(preset.id)"
                :name="preset.name"
                size="sm"
              />
              <div class="min-w-0">
                <div class="text-[13px] font-semibold truncate" style="color: var(--text-primary)">
                  {{ preset.name }}
                </div>
                <div class="text-[11px] font-mono-tech mt-0.5 truncate" style="color: var(--text-muted)">
                  {{ preset.protocol }}
                </div>
              </div>
            </div>
            <div class="flex items-center gap-1 shrink-0">
              <el-tag
                size="small"
                effect="light"
                :type="regionTagType(presetRegion(preset))"
              >
                {{ regionLabel(presetRegion(preset)) }}
              </el-tag>
              <el-tag
                v-if="connectedProviderMap.has(preset.id)"
                size="small"
                effect="light"
                type="success"
              >
                <el-icon class="me-0.5"><Check /></el-icon>
                {{ t('providerConnectedTag') }}
              </el-tag>
            </div>
          </div>

          <div class="px-4 py-2.5 flex-1 flex flex-col justify-between gap-2">
            <p class="text-[11.5px] line-clamp-2 leading-snug" style="color: var(--text-secondary)">
              {{ getLocalizedPresetDescription(preset, locale) }}
            </p>
            <div class="flex flex-wrap gap-1">
              <el-tag v-if="isDualRegion(preset.id)" size="small" effect="plain" type="primary">
                {{ t('providerDualRegionTag') }}
              </el-tag>
              <el-tag v-if="hasCapability(preset, 'reasoning')" size="small" effect="plain" type="warning">
                {{ t('providerTagReasoning') }}
              </el-tag>
              <el-tag v-if="hasCapability(preset, 'embedding')" size="small" effect="plain" type="success">
                {{ t('providerTagEmbedding') }}
              </el-tag>
              <el-tag v-if="!preset.requires_api_key" size="small" effect="plain" type="info">
                {{ t('providerTagNoKey') }}
              </el-tag>
            </div>
          </div>

          <div
            class="px-3.5 h-10 hairline-t flex items-center justify-between gap-2"
            style="background-color: var(--bg-subtle)"
          >
            <div class="flex items-center gap-2 min-w-0">
              <span class="text-[11px] truncate tabular-nums" style="color: var(--text-muted)">
                {{ t('providerModelsCount', { count: preset.models.length }) }}
              </span>
              <a
                v-if="preset.docs_url"
                :href="preset.docs_url"
                target="_blank"
                rel="noopener noreferrer"
                class="text-[11px] inline-flex items-center gap-0.5 shrink-0 hover:underline"
                style="color: var(--accent)"
                @click.stop
              >
                <el-icon :size="11"><Link /></el-icon>
                <span>{{ t('providerDocsLink') }}</span>
              </a>
            </div>
            <el-button
              size="small"
              :type="connectedProviderMap.has(preset.id) ? 'success' : 'primary'"
              plain
              :icon="connectedProviderMap.has(preset.id) ? Setting : Plus"
              class="shrink-0 whitespace-nowrap !px-2"
              @click.stop="openFromPreset(preset)"
            >
              {{ connectedProviderMap.has(preset.id) ? t('providerManageBtn') : t('providerAddPresetBtn') }}
            </el-button>
          </div>
        </el-card>
      </div>
    </div>

    <ProviderEditorDrawer
      v-model="drawerOpen"
      :provider="editingProvider"
      :preset="editingPreset"
      :is-new="isNewProvider"
      @save="onSaveProvider"
      @fetch-models="(id) => emit('fetchModels', id)"
    />
  </div>
</template>
