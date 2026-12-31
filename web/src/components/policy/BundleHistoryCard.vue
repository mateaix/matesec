<script setup lang="ts">
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { BundleHistoryItem } from '../../transport/adapter'

defineProps<{
  history: BundleHistoryItem[]
}>()

const { t, formatNumber, formatTime } = useI18n()
</script>

<template>
  <SectionPanel :title="t('bundleHistoryTitle')">
    <el-table
      :data="history"
      size="small"
      :empty-text="t('bundleHistoryEmpty')"
      style="width: 100%"
    >
      <el-table-column :label="t('colBundleId')" min-width="150">
        <template #default="{ row }">
          <span class="font-mono-tech font-medium" style="color: var(--text-primary)">{{ row.bundleId }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colVersion')" width="96">
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--accent-text)">v{{ row.version }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colRulesCount')" width="96" align="right">
        <template #default="{ row }">
          {{ t('rulesCount', { count: formatNumber(row.ruleCount) }) }}
        </template>
      </el-table-column>
      <el-table-column :label="t('colEtag')" min-width="170" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">{{ row.etag }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colDigest')" min-width="150" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">
            {{ row.sha256 ? row.sha256.slice(0, 16) : t('notAvailable') }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colPublishedAt')" width="150" align="right">
        <template #default="{ row }">
          <span class="tabular-nums" style="color: var(--text-muted)">
            {{ formatTime(row.createdAtMs, true) }}
          </span>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
