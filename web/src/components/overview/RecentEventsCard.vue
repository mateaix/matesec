<script setup lang="ts">
import { computed, ref } from 'vue'
import { Search, View } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import SeverityTag from '../common/SeverityTag.vue'
import { useI18n } from '../../i18n'
import { computeEventSeverity, type SeverityLevel } from '../../utils/security'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
}>()

const emit = defineEmits<{
  investigate: [event: SecurityEvent]
}>()

const { t, formatTime, localizeAction } = useI18n()
const severityFilter = ref<'all' | SeverityLevel>('all')
const query = ref('')

const rows = computed(() => {
  const q = query.value.trim().toLowerCase()
  return props.events
    .filter((ev) => {
      if (severityFilter.value !== 'all' && computeEventSeverity(ev) !== severityFilter.value) {
        return false
      }
      if (!q) return true
      return (
        ev.path.toLowerCase().includes(q) ||
        ev.sessionId.toLowerCase().includes(q) ||
        (ev.mcpTool ?? '').toLowerCase().includes(q)
      )
    })
    .slice(0, 8)
})

function actionTagType(action: string): 'success' | 'danger' | 'warning' | 'info' {
  if (action === 'allow') return 'success'
  if (action === 'block') return 'danger'
  if (action === 'honey_loot' || action === 'honeyloot') return 'info'
  return 'warning'
}
</script>

<template>
  <SectionPanel :title="t('recentEventsTitle')">
    <template #actions>
      <el-select v-model="severityFilter" size="small" class="!w-28">
        <el-option :label="t('sevAll')" value="all" />
        <el-option :label="t('sevCritical')" value="critical" />
        <el-option :label="t('sevHigh')" value="high" />
        <el-option :label="t('sevMedium')" value="medium" />
        <el-option :label="t('sevLow')" value="low" />
      </el-select>
      <el-input
        v-model="query"
        size="small"
        clearable
        :prefix-icon="Search"
        class="!w-52 max-w-full"
        :placeholder="t('searchEventsPlaceholder')"
      />
    </template>

    <el-table
      :data="rows"
      size="small"
      :empty-text="t('eventsEmpty')"
      style="width: 100%"
    >
      <el-table-column :label="t('colTime')" width="90">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums" style="color: var(--text-muted)">
            {{ formatTime(row.timeMs) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colSeverity')" width="92">
        <template #default="{ row }">
          <SeverityTag :level="computeEventSeverity(row)" />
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
      <el-table-column :label="t('colSession')" width="128" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">{{ row.sessionId }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colAction')" width="96">
        <template #default="{ row }">
          <el-tag size="small" effect="light" :type="actionTagType(row.action)">
            {{ localizeAction(row.action) }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('colActions')" width="96" align="right">
        <template #default="{ row }">
          <el-button
            type="primary"
            link
            size="small"
            :icon="View"
            @click="emit('investigate', row)"
          >
            {{ t('btnInvestigate') }}
          </el-button>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
