<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import SeverityTag from '../common/SeverityTag.vue'
import BatchActionBar from './BatchActionBar.vue'
import { useI18n } from '../../i18n'
import { useIncidentStore } from '../../composables/useIncidentStore'
import { computeEventRiskScore, computeEventSeverity } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
  selectedId?: string
}>()

const emit = defineEmits<{
  select: [event: SecurityEvent]
  batchIsolate: [sessionIds: string[]]
}>()

const { t, formatTime, localizeAction } = useI18n()
const { getStatus } = useIncidentStore()

const page = ref(1)
const pageSize = ref(10)
const selectedRows = ref<SecurityEvent[]>([])

watch(() => props.events.length, () => {
  const maxPage = Math.max(1, Math.ceil(props.events.length / pageSize.value))
  if (page.value > maxPage) page.value = maxPage
})

const pagedEvents = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return props.events.slice(start, start + pageSize.value)
})

function actionTagType(action: string): 'success' | 'danger' | 'warning' | 'info' {
  if (action === 'allow') return 'success'
  if (action === 'block') return 'danger'
  if (action === 'honey_loot' || action === 'honeyloot') return 'info'
  return 'warning'
}

function statusLabel(id: string): string {
  const st = getStatus(id)
  if (st === 'investigating') return t('statusInvestigating')
  if (st === 'contained') return t('statusContained')
  if (st === 'resolved') return t('statusResolved')
  return t('statusOpen')
}

function handleBatchIsolate() {
  const unique = Array.from(new Set(selectedRows.value.map((r) => r.sessionId).filter(Boolean)))
  if (unique.length) emit('batchIsolate', unique)
}

function handleExportJson() {
  const payload = selectedRows.value.length ? selectedRows.value : props.events
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `matesec-events-${Date.now()}.json`
  a.click()
  URL.revokeObjectURL(url)
}

function rowClassName({ row }: { row: SecurityEvent }) {
  return row.id === props.selectedId ? 'cursor-pointer current-row' : 'cursor-pointer'
}
</script>

<template>
  <SectionPanel :title="t('eventsTitle')">
    <BatchActionBar
      :selected-count="selectedRows.length"
      :total-count="events.length"
      @isolate="handleBatchIsolate"
      @export-json="handleExportJson"
    />

    <el-table
      :data="pagedEvents"
      size="small"
      highlight-current-row
      :empty-text="t('eventsEmpty')"
      :row-class-name="rowClassName"
      style="width: 100%"
      @row-click="(row: SecurityEvent) => emit('select', row)"
      @selection-change="(rows: SecurityEvent[]) => (selectedRows = rows)"
    >
      <el-table-column type="selection" width="38" />
      <el-table-column :label="t('colSeverity')" width="76">
        <template #default="{ row }">
          <SeverityTag :level="computeEventSeverity(row)" />
        </template>
      </el-table-column>
      <el-table-column :label="t('colRiskScore')" width="58" align="center">
        <template #default="{ row }">
          <span
            class="font-semibold tabular-nums"
            :style="{ color: computeEventRiskScore(row) >= 85 ? 'var(--sev-critical)' : computeEventRiskScore(row) >= 65 ? 'var(--sev-high)' : 'var(--text-secondary)' }"
          >
            {{ computeEventRiskScore(row) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colPathMcp')" min-width="140" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-primary)">
            {{ row.path }}
            <span v-if="row.mcpTool" style="color: var(--accent-text)"> [{{ row.mcpTool }}]</span>
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colAction')" width="84">
        <template #default="{ row }">
          <el-tag size="small" effect="light" :type="actionTagType(row.action)">
            {{ localizeAction(row.action) }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('colStatus')" width="80" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="text-[11.5px]" style="color: var(--text-secondary)">
            {{ statusLabel(row.id) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colTime')" width="86" align="right">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums whitespace-nowrap" style="color: var(--text-muted)">
            {{ formatTime(row.timeMs) }}
          </span>
        </template>
      </el-table-column>
    </el-table>

    <div class="px-4 py-3 hairline-t flex items-center justify-end">
      <el-pagination
        v-model:current-page="page"
        v-model:page-size="pageSize"
        :total="events.length"
        :page-sizes="[10, 20, 50]"
        size="small"
        layout="total, prev, pager, next"
      />
    </div>
  </SectionPanel>
</template>
