<script setup lang="ts">
import { Delete, Search } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import type {
  HostActionItem,
  HostAllowlistItem,
  HostAuditReportItem,
} from '../../transport/adapter'
import { formatHostDateTime, formatHostTimeCompact } from '../../utils/hostI18n'
import { useI18n } from '../../i18n'

defineProps<{
  auditReport: HostAuditReportItem | null
  allowlist: HostAllowlistItem[]
  actions: HostActionItem[]
  probing: boolean
}>()

const emit = defineEmits<{
  runProbe: []
  revokeAllowlist: [id: string]
}>()

const { t } = useI18n()

function findingTagType(sev: string): 'danger' | 'warning' | 'info' {
  if (sev === 'critical' || sev === 'high') return 'danger'
  if (sev === 'medium') return 'warning'
  return 'info'
}

function actionStatusType(status: string): 'success' | 'danger' | 'warning' {
  if (status === 'ok') return 'success'
  if (status === 'failed') return 'danger'
  return 'warning'
}

function formatTime(ms: number): string {
  return formatHostTimeCompact(ms)
}
</script>

<template>
  <div class="grid grid-cols-1 2xl:grid-cols-12 gap-4 items-stretch">
    <!-- Left: Remote Active Probe Report -->
    <div class="2xl:col-span-6">
      <SectionPanel :title="t('hostAuditTitle')" :subtitle="t('hostAuditSubtitle')" padded class="h-full">
        <template #actions>
          <div class="flex flex-wrap items-center gap-2">
            <span
              v-if="auditReport"
              class="text-[11px] font-mono tabular-nums"
              style="color: var(--text-muted)"
            >
              {{ t('hostAuditCheckedAt') }} {{ formatHostDateTime(auditReport.received_at_ms || auditReport.checked_at) }}
            </span>
            <el-tag
              v-if="auditReport"
              size="small"
              :type="auditReport.score >= 80 ? 'success' : auditReport.score >= 50 ? 'warning' : 'danger'"
              effect="light"
              class="tabular-nums font-semibold"
            >
              {{ t('hostAuditScoreLabel') }}: {{ auditReport.score }}/100
            </el-tag>
            <el-button size="small" type="primary" :loading="probing" :icon="Search" @click="emit('runProbe')">
              {{ t('hostProbeBtn') }}
            </el-button>
          </div>
        </template>

        <div v-if="!auditReport" class="py-8 text-center text-xs" style="color: var(--text-muted)">
          {{ t('hostAuditEmpty') }}
        </div>
        <div v-else-if="auditReport.findings.length === 0" class="py-8 text-center text-xs text-emerald-500">
          {{ t('hostAuditClean') }}
        </div>
        <div v-else class="space-y-2 max-h-[300px] overflow-y-auto soc-scroll pr-1">
          <div
            v-for="f in auditReport.findings"
            :key="f.id"
            class="p-2.5 rounded-lg border space-y-1"
            style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <el-tag size="small" :type="findingTagType(f.severity)" effect="light" class="uppercase shrink-0 !text-[10px] !h-4 !px-1">
                  {{ f.severity }}
                </el-tag>
                <span class="text-xs font-medium truncate" style="color: var(--text-primary)">{{ f.title }}</span>
              </div>
              <span class="text-[10px] font-mono shrink-0" style="color: var(--text-muted)">{{ f.category }}</span>
            </div>
            <div class="text-[11px] truncate" style="color: var(--text-secondary)" :title="f.detail">{{ f.detail }}</div>
            <div class="text-[11px] font-mono truncate" style="color: var(--el-color-primary)" :title="f.remediation">
              {{ f.remediation }}
            </div>
          </div>
        </div>
      </SectionPanel>
    </div>

    <!-- Right: Trusted Host Baseline & Remote Action Log -->
    <div class="2xl:col-span-6 flex flex-col gap-4">
      <SectionPanel :title="t('hostAllowlistTitle')" :subtitle="t('hostAllowlistSubtitle')" padded>
        <div v-if="allowlist.length === 0" class="py-3 text-center text-xs" style="color: var(--text-muted)">
          {{ t('hostAllowlistEmpty') }}
        </div>
        <div v-else class="flex flex-wrap gap-2 max-h-[120px] overflow-y-auto soc-scroll">
          <el-tag
            v-for="entry in allowlist"
            :key="entry.id"
            size="small"
            type="success"
            effect="plain"
            class="inline-flex items-center gap-1"
          >
            <span class="font-mono">{{ entry.kind }}: {{ entry.value }}</span>
            <el-button
              text
              size="small"
              class="!p-0 !h-4 !w-4 !ml-0.5"
              :icon="Delete"
              @click="emit('revokeAllowlist', entry.id)"
            />
          </el-tag>
        </div>
      </SectionPanel>

      <SectionPanel :title="t('hostActionsTitle')" :subtitle="t('hostActionsSubtitle')" padded class="flex-1">
        <el-table :data="actions" size="small" max-height="190" class="w-full" :empty-text="t('hostActionsEmpty')">
          <el-table-column :label="t('hostColActionType')" width="132">
            <template #default="{ row }">
              <code class="text-[11px] font-mono">{{ row.action_type }}</code>
            </template>
          </el-table-column>
          <el-table-column :label="t('hostColTarget')" width="135" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="text-xs font-mono">{{ row.target }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('hostColStatus')" width="78">
            <template #default="{ row }">
              <el-tag size="small" :type="actionStatusType(row.status)" effect="light">
                {{ row.status }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('hostColResult')" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="text-xs" style="color: var(--text-secondary)">{{ row.message || '-' }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('hostColTime')" width="118" align="right">
            <template #default="{ row }">
              <span
                class="text-[11px] font-mono tabular-nums whitespace-nowrap"
                style="color: var(--text-muted)"
                :title="formatHostDateTime(row.completed_at_ms || row.created_at_ms)"
              >
                {{ formatTime(row.completed_at_ms || row.created_at_ms) }}
              </span>
            </template>
          </el-table-column>
        </el-table>
      </SectionPanel>
    </div>
  </div>
</template>
