<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Aim, View } from '@element-plus/icons-vue'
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
  investigate: [event: SecurityEvent]
  batchIsolate: [sessionIds: string[]]
}>()

const { t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()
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

function onRowClick(row: SecurityEvent, column: { type?: string } | undefined) {
  if (column?.type === 'selection') return
  emit('select', row)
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
      @row-click="onRowClick"
      @selection-change="(rows: SecurityEvent[]) => (selectedRows = rows)"
    >
      <el-table-column type="selection" width="38" />
      <el-table-column :label="t('colSeverity')" width="80">
        <template #default="{ row }">
          <SeverityTag :level="computeEventSeverity(row)" />
        </template>
      </el-table-column>
      <el-table-column :label="t('colRiskScore')" width="62" align="center">
        <template #default="{ row }">
          <span
            class="font-semibold tabular-nums"
            :style="{ color: computeEventRiskScore(row) >= 85 ? 'var(--sev-critical)' : computeEventRiskScore(row) >= 65 ? 'var(--sev-high)' : 'var(--text-secondary)' }"
          >
            {{ computeEventRiskScore(row) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colPathMcp')" min-width="200" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-primary)">
            {{ row.path }}
            <span v-if="row.mcpTool" style="color: var(--accent-text)"> [{{ row.mcpTool }}]</span>
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colStage')" width="130" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="text-[12px]" style="color: var(--text-secondary)">
            {{ localizeStage(row.stage) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colAction')" width="96">
        <template #default="{ row }">
          <el-tag size="small" effect="light" :type="actionTagType(row.action)">
            {{ localizeAction(row.action) }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('colStatus')" width="84" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="text-[11.5px]" style="color: var(--text-secondary)">
            {{ statusLabel(row.id) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colLatency')" width="74" align="right">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums whitespace-nowrap" style="color: var(--status-allow)">
            {{ formatNumber(row.latencyUs) }}µs
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colTime')" width="92" align="right">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums whitespace-nowrap" style="color: var(--text-muted)">
            {{ formatTime(row.timeMs) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colActions')" width="84" align="right">
        <template #default="{ row }">
          <div class="inline-flex items-center gap-1">
            <el-tooltip :content="t('eventDetailTitle')" placement="top" :show-after="200">
              <el-button
                text
                size="small"
                class="!px-1.5"
                :icon="View"
                :aria-label="t('eventDetailTitle')"
                @click.stop="emit('select', row)"
              />
            </el-tooltip>
            <el-tooltip :content="t('btnInvestigate')" placement="top" :show-after="200">
              <el-button
                text
                size="small"
                type="primary"
                class="!px-1.5"
                :icon="Aim"
                :aria-label="t('btnInvestigate')"
                @click.stop="emit('investigate', row)"
              />
            </el-tooltip>
          </div>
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
