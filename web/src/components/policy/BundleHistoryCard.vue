<script setup lang="ts">
import { ref } from 'vue'
import { Download, RefreshLeft } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { BundleHistoryItem, TransportAdapter } from '../../transport/adapter'

const props = defineProps<{
  history: BundleHistoryItem[]
  activeEtag?: string
  adapter?: TransportAdapter
}>()

const emit = defineEmits<{
  rolledBack: []
}>()

const { t, formatNumber, formatTime } = useI18n()
const rollingEtag = ref('')

function downloadUrl(etag: string): string {
  return props.adapter ? props.adapter.bundleDownloadUrl(etag) : `/api/v1/bundles/download?etag=${encodeURIComponent(etag)}`
}

async function handleRollback(row: BundleHistoryItem) {
  if (!props.adapter) return
  try {
    await ElMessageBox.confirm(
      t('bundleRollbackConfirm', { version: row.version }),
      t('bundleRollbackBtn'),
      {
        type: 'warning',
        confirmButtonText: t('bundleRollbackBtn'),
        cancelButtonText: t('cancelBtn'),
      },
    )
  } catch {
    return
  }
  rollingEtag.value = row.etag
  try {
    const res = await props.adapter.rollbackBundle(row.etag)
    if (!res.ok) {
      ElMessage.error(res.error || 'Rollback failed')
      return
    }
    ElMessage.success(t('bundleRolledBackMsg', { version: res.version || row.version }))
    emit('rolledBack')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    rollingEtag.value = ''
  }
}
</script>

<template>
  <SectionPanel :title="t('bundleHistoryTitle')">
    <el-table
      :data="history"
      size="small"
      :empty-text="t('bundleHistoryEmpty')"
      style="width: 100%"
    >
      <el-table-column :label="t('colBundleId')" min-width="145">
        <template #default="{ row }">
          <span class="font-mono-tech font-medium" style="color: var(--text-primary)">{{ row.bundleId }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colVersion')" width="140">
        <template #default="{ row }">
          <div class="flex items-center gap-1.5">
            <span class="font-mono-tech" style="color: var(--accent-text)">v{{ row.version }}</span>
            <el-tag v-if="activeEtag && row.etag === activeEtag" size="small" type="success" effect="plain">
              {{ t('bundleActiveBadge') }}
            </el-tag>
          </div>
        </template>
      </el-table-column>
      <el-table-column :label="t('colRulesCount')" width="88" align="right">
        <template #default="{ row }">
          {{ t('rulesCount', { count: formatNumber(row.ruleCount) }) }}
        </template>
      </el-table-column>
      <el-table-column :label="t('colEtag')" min-width="160" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">{{ row.etag }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colDigest')" min-width="135" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">
            {{ row.sha256 ? row.sha256.slice(0, 16) : t('notAvailable') }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colPublishedAt')" width="142" align="right">
        <template #default="{ row }">
          <span class="tabular-nums" style="color: var(--text-muted)">
            {{ formatTime(row.createdAtMs, true) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colActions')" width="190" align="right">
        <template #default="{ row }">
          <div class="flex items-center justify-end gap-1">
            <el-button
              tag="a"
              :href="downloadUrl(row.etag)"
              target="_blank"
              rel="noopener"
              size="small"
              text
              type="primary"
              :icon="Download"
            >
              {{ t('bundleDownloadBtn') }}
            </el-button>
            <el-button
              v-if="adapter && (!activeEtag || row.etag !== activeEtag)"
              size="small"
              text
              type="warning"
              :icon="RefreshLeft"
              :loading="rollingEtag === row.etag"
              @click="handleRollback(row)"
            >
              {{ t('bundleRollbackBtn') }}
            </el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
