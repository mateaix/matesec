<script setup lang="ts">
import { ref, watch } from 'vue'
import { Bell, Promotion } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { AlertWebhookItem, TransportAdapter } from '../../transport/adapter'

const props = defineProps<{
  config: AlertWebhookItem
  adapter: TransportAdapter
}>()

const emit = defineEmits<{
  saved: [cfg: AlertWebhookItem]
}>()

const { t } = useI18n()

const form = ref<AlertWebhookItem>({
  url: props.config.url,
  enabled: props.config.enabled,
  min_severity: props.config.min_severity || 4,
  cooldown_secs: props.config.cooldown_secs || 60,
})
const saving = ref(false)
const testing = ref(false)

watch(
  () => props.config,
  (next) => {
    form.value = {
      url: next.url || '',
      enabled: Boolean(next.enabled),
      min_severity: next.min_severity || 4,
      cooldown_secs: next.cooldown_secs ?? 60,
    }
  },
  { deep: true },
)

async function handleSave() {
  saving.value = true
  try {
    const res = await props.adapter.saveAlertWebhook(form.value)
    if (!res.ok) {
      ElMessage.error(res.error || 'Save failed')
      return
    }
    ElMessage.success(t('webhookSavedMsg'))
    if (res.config) emit('saved', res.config)
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    saving.value = false
  }
}

async function handleTest() {
  testing.value = true
  try {
    const res = await props.adapter.testAlertWebhook()
    if (!res.ok) {
      ElMessage.error(res.error || 'Webhook test failed')
      return
    }
    ElMessage.success(t('webhookTestSentMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    testing.value = false
  }
}
</script>

<template>
  <SectionPanel :title="t('webhookTitle')" :subtitle="t('webhookSubtitle')">
    <div class="space-y-3">
      <div class="flex items-center gap-3 flex-wrap">
        <el-switch v-model="form.enabled" :active-text="t('webhookEnabledLabel')" />
        <el-input
          v-model="form.url"
          size="small"
          class="flex-1 min-w-[260px]"
          placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
        />
      </div>

      <div class="flex items-center justify-between gap-3 flex-wrap">
        <div class="flex items-center gap-3 flex-wrap text-[12px]" style="color: var(--text-muted)">
          <span class="flex items-center gap-1.5">
            {{ t('webhookMinSeverityLabel') }}
            <el-select v-model="form.min_severity" size="small" class="!w-28">
              <el-option :value="3" label="Sev ≥ 3" />
              <el-option :value="4" label="Sev ≥ 4" />
              <el-option :value="5" label="Sev = 5" />
            </el-select>
          </span>
          <span class="flex items-center gap-1.5">
            {{ t('webhookCooldownLabel') }}
            <el-input-number v-model="form.cooldown_secs" size="small" :min="0" :max="3600" class="!w-28" />
            <span>s</span>
          </span>
        </div>

        <div class="flex items-center gap-2">
          <el-button
            size="small"
            :icon="Bell"
            :loading="testing"
            :disabled="!form.url.trim()"
            @click="handleTest"
          >
            {{ t('webhookTestBtn') }}
          </el-button>
          <el-button
            type="primary"
            size="small"
            :icon="Promotion"
            :loading="saving"
            @click="handleSave"
          >
            {{ t('webhookSaveBtn') }}
          </el-button>
        </div>
      </div>
    </div>
  </SectionPanel>
</template>
