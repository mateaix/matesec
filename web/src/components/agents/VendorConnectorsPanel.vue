<script setup lang="ts">
import { computed, ref } from 'vue'
import { Connection, Delete, Plus, Promotion, Search, Setting } from '@element-plus/icons-vue'
import BrandLogoBadge from '../common/BrandLogoBadge.vue'
import { getVendorLogo } from '../../assets/vendors'
import VendorConnectorDrawer from './VendorConnectorDrawer.vue'
import { useI18n } from '../../i18n'
import type { SecurityVendorTemplateItem, VendorConnectorItem } from '../../transport/adapter'

const props = defineProps<{
  catalog: SecurityVendorTemplateItem[]
  connectors: VendorConnectorItem[]
}>()

const emit = defineEmits<{
  save: [conn: VendorConnectorItem, isNew: boolean]
  delete: [id: string]
  probe: [id: string]
  dispatchTest: [id: string]
}>()

const { t } = useI18n()

const regionFilter = ref<'all' | 'cn' | 'global' | 'oss'>('all')
const query = ref('')
const drawerOpen = ref(false)
const editingConn = ref<VendorConnectorItem | null>(null)
const isNewConn = ref(false)

const cnCount = computed(() => props.catalog.filter((v) => v.region === 'cn').length)
const globalCount = computed(() => props.catalog.filter((v) => v.region === 'global').length)
const ossCount = computed(() => props.catalog.filter((v) => v.region === 'oss').length)

const regionOptions = computed(() => [
  { value: 'all', label: `${t('vendorsRegionAll')} (${props.catalog.length})` },
  { value: 'cn', label: `${t('vendorsRegionCn')} (${cnCount.value})` },
  { value: 'global', label: `${t('vendorsRegionGlobal')} (${globalCount.value})` },
  { value: 'oss', label: `${t('vendorsRegionOss')} (${ossCount.value})` },
])

const filteredCatalog = computed(() => {
  const q = query.value.trim().toLowerCase()
  return props.catalog.filter((v) => {
    if (regionFilter.value !== 'all' && v.region !== regionFilter.value) return false
    if (!q) return true
    return (
      v.vendor.toLowerCase().includes(q) ||
      v.product.toLowerCase().includes(q) ||
      v.category.toLowerCase().includes(q) ||
      v.id.toLowerCase().includes(q) ||
      v.protocols.some((p) => p.toLowerCase().includes(q))
    )
  })
})

function regionTagType(region: string): 'warning' | 'primary' | 'success' {
  if (region === 'cn') return 'warning'
  if (region === 'global') return 'primary'
  return 'success'
}

function regionLabel(region: string): string {
  if (region === 'cn') return t('vendorsRegionCn')
  if (region === 'global') return t('vendorsRegionGlobal')
  return t('vendorsRegionOss')
}

function openFromTemplate(tmpl: SecurityVendorTemplateItem) {
  editingConn.value = {
    id: `${tmpl.id}-${Date.now() % 1000}`,
    vendor_id: tmpl.id,
    name: tmpl.product,
    vendor: tmpl.vendor,
    product: tmpl.product,
    region: tmpl.region,
    category: tmpl.category,
    endpoint: tmpl.default_endpoint,
    format: tmpl.default_format,
    api_token: '',
    enabled: true,
    auto_dispatch: true,
    health_status: 'unknown',
    last_latency_ms: 0,
    dispatched_count: 0,
    updated_at_ms: 0,
  }
  isNewConn.value = true
  drawerOpen.value = true
}

function openEditConnector(c: VendorConnectorItem) {
  editingConn.value = c
  isNewConn.value = false
  drawerOpen.value = true
}

function onSave(conn: VendorConnectorItem, isNew: boolean) {
  emit('save', conn, isNew)
  drawerOpen.value = false
}
</script>

<template>
  <div class="space-y-5">
    <!-- Connected Platforms -->
    <div v-if="connectors.length" class="space-y-3">
      <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
        {{ t('vendorsConnectedTitle') }} ({{ connectors.length }})
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        <el-card
          v-for="c in connectors"
          :key="c.id"
          shadow="never"
          class="soc-card !p-0 overflow-hidden"
          :body-style="{ padding: '0', display: 'flex', flexDirection: 'column', height: '100%' }"
        >
          <div class="px-5 pt-4 flex items-start justify-between gap-2">
            <div class="flex items-start gap-2.5 min-w-0">
              <BrandLogoBadge
                :src="getVendorLogo(c.vendor_id)"
                :name="c.vendor"
                size="md"
                class="mt-0.5"
              />
              <div class="min-w-0">
                <div class="flex items-center gap-1.5 flex-wrap">
                  <span class="text-[14px] font-semibold truncate" style="color: var(--text-primary)">{{ c.product }}</span>
                  <el-tag size="small" :type="regionTagType(c.region)" effect="light">{{ regionLabel(c.region) }}</el-tag>
                </div>
                <div class="text-[11px] font-mono-tech truncate mt-0.5" style="color: var(--text-muted)">
                  {{ c.vendor }} · {{ c.endpoint }}
                </div>
              </div>
            </div>
            <el-tag size="small" effect="plain" class="font-mono-tech shrink-0">{{ c.format.toUpperCase() }}</el-tag>
          </div>
          <div class="px-5 py-3 flex-1 flex flex-wrap items-center gap-1.5 text-[11.5px]">
            <el-tag size="small" effect="plain" type="info">{{ c.category }}</el-tag>
            <el-tag size="small" effect="plain" :type="c.health_status === 'healthy' ? 'success' : 'info'">
              {{ c.health_status }} ({{ c.last_latency_ms }}ms)
            </el-tag>
            <el-tag v-if="c.api_token" size="small" effect="plain" type="success" class="font-mono-tech">{{ c.api_token }}</el-tag>
            <el-tag size="small" effect="plain" class="tabular-nums">{{ c.dispatched_count }}</el-tag>
          </div>
          <div class="px-3 h-11 hairline-t flex items-center justify-end gap-0.5 flex-wrap" style="background-color: var(--bg-subtle)">
            <el-button text size="small" class="!px-1.5" :icon="Promotion" @click="emit('dispatchTest', c.id)">{{ t('vendorsDispatchTestBtn') }}</el-button>
            <el-button text size="small" class="!px-1.5" :icon="Connection" @click="emit('probe', c.id)">{{ t('providerProbeBtn') }}</el-button>
            <el-button text size="small" class="!px-1.5" :icon="Setting" @click="openEditConnector(c)">{{ t('providerConfigBtn') }}</el-button>
            <el-button text type="danger" size="small" class="!px-1.5" :icon="Delete" @click="emit('delete', c.id)" />
          </div>
        </el-card>
      </div>
    </div>

    <!-- 30 Global & China Security Vendor Marketplace -->
    <div class="space-y-3">
      <div class="flex items-center justify-between gap-3 flex-wrap">
        <div class="text-[14px] font-semibold" style="color: var(--text-primary)">
          {{ t('vendorsMarketplaceTitle') }}
        </div>
        <div class="flex items-center gap-2 flex-wrap max-w-full">
          <div class="overflow-x-auto max-w-full">
            <el-segmented v-model="regionFilter" :options="regionOptions" size="small" class="soc-region-segmented" />
          </div>
          <el-input
            v-model="query"
            size="small"
            clearable
            :prefix-icon="Search"
            :placeholder="t('vendorsSearchPlaceholder')"
            class="!w-56"
          />
        </div>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3.5">
        <el-card
          v-for="v in filteredCatalog"
          :key="v.id"
          shadow="never"
          class="soc-card cursor-pointer hover:border-[var(--accent)] transition-colors !p-0 overflow-hidden"
          :body-style="{ padding: '0', display: 'flex', flexDirection: 'column', height: '100%' }"
          @click="openFromTemplate(v)"
        >
          <div class="px-4 pt-3.5 space-y-2 flex-1">
            <div class="flex items-center justify-between gap-1.5">
              <el-tag size="small" :type="regionTagType(v.region)" effect="light">{{ regionLabel(v.region) }}</el-tag>
              <div class="flex items-center gap-1">
                <el-tag v-if="v.supports_mcp" size="small" type="success" effect="plain">{{ t('vendorsMcpReadyTag') }}</el-tag>
                <el-tag size="small" type="info" effect="plain">{{ v.category }}</el-tag>
              </div>
            </div>
            <div class="flex items-center gap-2.5 min-w-0">
              <BrandLogoBadge
                :src="getVendorLogo(v.id)"
                :name="v.vendor"
                size="md"
              />
              <div class="min-w-0">
                <div class="text-[13px] font-semibold leading-snug truncate" style="color: var(--text-primary)">
                  {{ v.product }}
                </div>
                <div class="text-[11px] truncate" style="color: var(--text-muted)">
                  {{ v.vendor }}
                </div>
              </div>
            </div>
            <p class="text-[11.5px] line-clamp-2 leading-relaxed" style="color: var(--text-secondary)">
              {{ v.description }}
            </p>
          </div>
          <div class="px-4 h-10 mt-3 hairline-t flex items-center justify-between gap-2" style="background-color: var(--bg-subtle)">
            <span class="text-[10.5px] font-mono-tech uppercase truncate min-w-0" style="color: var(--text-muted)">
              {{ v.default_format }} · {{ v.protocols.join('/') }}
            </span>
            <el-button size="small" type="primary" plain class="shrink-0 !px-2.5 !h-6" :icon="Plus" @click.stop="openFromTemplate(v)">
              {{ t('vendorsConnectBtn') }}
            </el-button>
          </div>
        </el-card>
      </div>
    </div>

    <VendorConnectorDrawer
      v-model="drawerOpen"
      :connector="editingConn"
      :is-new="isNewConn"
      @save="onSave"
    />
  </div>
</template>
