<script setup lang="ts">
import { computed, ref } from 'vue'
import { Search } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
}>()

const emit = defineEmits<{
  select: [event: SecurityEvent]
}>()

const { t, formatNumber, formatTime, localizeAction, localizeStage } = useI18n()

const actionFilter = ref<'all' | 'tarpit' | 'block' | 'allow'>('all')
const searchQuery = ref('')

const actionFilterOptions = computed<{ value: 'all' | 'tarpit' | 'block' | 'allow'; label: string }[]>(() => [
  { value: 'all', label: t('filterAll') },
  { value: 'tarpit', label: localizeAction('tarpit') },
  { value: 'block', label: localizeAction('block') },
  { value: 'allow', label: localizeAction('allow') },
])

const filteredEvents = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return props.events.filter((ev) => {
    if (actionFilter.value !== 'all' && ev.action !== actionFilter.value) return false
    if (!q) return true
    return (
      ev.path.toLowerCase().includes(q) ||
      (ev.mcpTool ?? '').toLowerCase().includes(q) ||
      ev.sessionId.toLowerCase().includes(q) ||
      (ev.mitreTechnique ?? '').toLowerCase().includes(q) ||
      (ev.owaspLlm ?? '').toLowerCase().includes(q) ||
      ev.matchedRules.some((r) => r.toLowerCase().includes(q))
    )
  })
})

function actionTagType(action: string): 'success' | 'danger' | 'warning' | 'info' {
  if (action === 'allow') return 'success'
  if (action === 'block') return 'danger'
  if (action === 'honey_loot' || action === 'honeyloot') return 'info'
  return 'warning'
}
</script>

<template>
  <SectionPanel
    :title="t('eventsTitle')"
    :subtitle="t('eventsCountSummary', { shown: formatNumber(filteredEvents.length), total: formatNumber(events.length) })"
  >
    <template #actions>
      <el-segmented
        v-model="actionFilter"
        :options="actionFilterOptions"
        size="small"
      />
      <el-input
        v-model="searchQuery"
        size="small"
        clearable
        :prefix-icon="Search"
        class="!w-60 max-w-full"
        :placeholder="t('searchEventsPlaceholder')"
      />
    </template>

    <el-table
      :data="filteredEvents"
      size="small"
      highlight-current-row
      :empty-text="t('eventsEmpty')"
      style="width: 100%"
      row-class-name="cursor-pointer"
      @row-click="(row: SecurityEvent) => emit('select', row)"
    >
      <el-table-column :label="t('colTime')" width="84">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums" style="color: var(--text-muted)">
            {{ formatTime(row.timeMs) }}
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
      <el-table-column :label="t('colStage')" min-width="115" show-overflow-tooltip>
        <template #default="{ row }">
          <span style="color: var(--text-secondary)">{{ localizeStage(row.stage) }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colPathMcp')" min-width="155" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-primary)">
            {{ row.path }}
            <span v-if="row.mcpTool" style="color: var(--accent-text)"> [{{ row.mcpTool }}]</span>
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colSession')" width="112" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">{{ row.sessionId }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colLatency')" width="78" align="right">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums" style="color: var(--status-allow)">
            {{ formatNumber(row.latencyUs) }}µs
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colMitre')" min-width="120" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--status-dlp)">
            {{ row.mitreTechnique || row.owaspLlm || t('notAvailable') }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colRules')" min-width="135" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--status-honey)">
            {{ row.matchedRules.join(', ') || t('notAvailable') }}
          </span>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
