<script setup lang="ts">
import { Download } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { AdminAuditLogItem } from '../../transport/adapter'

defineProps<{
  logs: AdminAuditLogItem[]
}>()

const { t, formatTime } = useI18n()

function resultType(result: string): 'success' | 'warning' | 'danger' | 'info' {
  if (result === 'ok') return 'success'
  if (result === 'denied' || result === 'rejected') return 'warning'
  if (result === 'error') return 'danger'
  return 'info'
}

function resultLabel(result: string): string {
  if (result === 'ok') return t('govAuditStatusOk')
  if (result === 'denied' || result === 'rejected') return t('govAuditStatusDenied')
  if (result === 'error') return t('govAuditStatusError')
  return result
}

function exportAudit() {
  window.open('/api/v1/audit/export', '_blank', 'noopener')
}
</script>

<template>
  <SectionPanel :title="t('govAuditTitle')" :subtitle="t('govAuditSubtitle')">
    <template #actions>
      <el-button size="small" :icon="Download" @click="exportAudit">
        {{ t('govAuditExportBtn') }}
      </el-button>
    </template>

    <el-table :data="logs" size="small" style="width: 100%" :empty-text="t('govAuditEmpty')">
      <el-table-column :label="t('colTime')" width="145">
        <template #default="{ row }">
          <span class="tabular-nums text-[11.5px]" style="color: var(--text-muted)">
            {{ formatTime(row.timestamp_ms, true) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column prop="actor" :label="t('govColActor')" width="120" />
      <el-table-column :label="t('govColAuditAction')" width="145">
        <template #default="{ row }">
          <span class="font-mono-tech text-[11.5px]">{{ row.action }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('govColTarget')" min-width="140" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech text-[11.5px]">{{ row.target }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colStatus')" width="92" align="center">
        <template #default="{ row }">
          <el-tag size="small" :type="resultType(row.result)" effect="light">
            {{ resultLabel(row.result) }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="detail" :label="t('govColDetail')" min-width="200" show-overflow-tooltip />
    </el-table>
  </SectionPanel>
</template>
