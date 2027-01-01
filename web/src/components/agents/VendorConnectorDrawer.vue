<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import BrandLogoBadge from '../common/BrandLogoBadge.vue'
import { getVendorLogo } from '../../assets/vendors'
import { useI18n } from '../../i18n'
import type { VendorConnectorItem } from '../../transport/adapter'

const open = defineModel<boolean>({ default: false })

const props = defineProps<{
  connector: VendorConnectorItem | null
  isNew: boolean
}>()

const emit = defineEmits<{
  save: [conn: VendorConnectorItem, isNew: boolean]
}>()

const { locale, t } = useI18n()
const drawerDirection = computed(() => (locale.value === 'ar' ? 'ltr' : 'rtl'))

const form = reactive<VendorConnectorItem>({
  id: '',
  vendor_id: '',
  name: '',
  vendor: '',
  product: '',
  region: 'cn',
  category: 'SIEM',
  endpoint: '',
  format: 'ocsf',
  api_token: '',
  enabled: true,
  auto_dispatch: true,
  health_status: 'unknown',
  last_latency_ms: 0,
  dispatched_count: 0,
  updated_at_ms: 0,
})

watch(
  () => [open.value, props.connector],
  () => {
    if (!open.value || !props.connector) return
    Object.assign(form, JSON.parse(JSON.stringify(props.connector)))
  },
  { immediate: true },
)

function handleSave() {
  if (!form.id.trim() || !form.endpoint.trim()) return
  emit('save', JSON.parse(JSON.stringify(form)), props.isNew)
}
</script>

<template>
  <el-drawer
    v-model="open"
    :direction="drawerDirection"
    size="480px"
    append-to-body
    class="soc-inspector-drawer"
  >
    <template #header>
      <div class="flex items-center gap-2.5 min-w-0">
        <BrandLogoBadge
          :src="getVendorLogo(form.vendor_id)"
          :name="form.vendor || form.product"
          size="md"
        />
        <div class="min-w-0">
          <div class="text-[15px] font-semibold truncate" style="color: var(--text-primary)">
            {{ form.product || form.name }}
          </div>
          <div class="text-[11.5px]" style="color: var(--text-muted)">
            {{ form.vendor }} · {{ form.category }}
          </div>
        </div>
      </div>
    </template>

    <el-form label-position="top" size="small" class="space-y-1">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <el-form-item :label="t('providerIdLabel')">
          <el-input v-model="form.id" :disabled="!isNew" class="font-mono-tech" />
        </el-form-item>
        <el-form-item :label="t('vendorsFormatLabel')">
          <el-select v-model="form.format" class="w-full">
            <el-option value="ocsf" label="OCSF JSON" />
            <el-option value="cef" label="CEF (Syslog)" />
            <el-option value="leef" label="LEEF (QRadar/SOC)" />
            <el-option value="json" label="JSON Webhook" />
          </el-select>
        </el-form-item>
      </div>

      <el-form-item :label="t('providerBaseUrlLabel')">
        <el-input v-model="form.endpoint" class="font-mono-tech" />
      </el-form-item>

      <el-form-item :label="t('vendorsTokenLabel')">
        <el-input
          v-model="form.api_token"
          type="password"
          show-password
          :placeholder="t('providerApiKeyKeepHint')"
        />
      </el-form-item>

      <div class="grid grid-cols-2 gap-3 pt-1">
        <div class="flex items-center justify-between px-3 py-2 rounded-md border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
          <span class="text-[12px]" style="color: var(--text-secondary)">{{ t('slmActiveBadge') }}</span>
          <el-switch v-model="form.enabled" size="small" />
        </div>
        <div class="flex items-center justify-between px-3 py-2 rounded-md border" style="background-color: var(--bg-subtle); border-color: var(--border-hairline)">
          <span class="text-[12px]" style="color: var(--text-secondary)">{{ t('vendorsAutoDispatchLabel') }}</span>
          <el-switch v-model="form.auto_dispatch" size="small" />
        </div>
      </div>
    </el-form>

    <template #footer>
      <div class="flex items-center justify-end gap-2 w-full">
        <el-button @click="open = false">{{ t('expertsCancelBtn') }}</el-button>
        <el-button type="primary" :disabled="!form.id.trim() || !form.endpoint.trim()" @click="handleSave">
          {{ t('expertsSaveBtn') }}
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>
