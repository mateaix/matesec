<script setup lang="ts">
import { computed } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { ThreatIntelSummary } from '../../transport/adapter'

const props = defineProps<{
  intel: ThreatIntelSummary
}>()

const { t, formatNumber } = useI18n()

const intelRows = computed(() => {
  const rows: { framework: string; key: string; name: string; count: number; isMitre: boolean }[] = []
  for (const [name, count] of Object.entries(props.intel.byMitreTechnique)) {
    rows.push({ framework: t('intelMitre'), key: `mitre:${name}`, name, count: Number(count), isMitre: true })
  }
  for (const [name, count] of Object.entries(props.intel.byOwaspLlm)) {
    rows.push({ framework: t('intelOwasp'), key: `owasp:${name}`, name, count: Number(count), isMitre: false })
  }
  return rows.sort((a, b) => b.count - a.count)
})
</script>

<template>
  <SectionPanel :title="t('threatIntelTitle')" :subtitle="t('threatIntelSubtitle')">
    <template #actions>
      <el-button
        tag="a"
        href="/api/v1/report/markdown"
        target="_blank"
        rel="noopener"
        size="small"
      >
        {{ t('exportReport') }}
      </el-button>
    </template>

    <el-table
      :data="intelRows"
      size="small"
      :empty-text="t('threatIntelEmpty')"
      style="width: 100%"
    >
      <el-table-column :label="t('colFramework')" width="180">
        <template #default="{ row }">
          <el-tag
            size="small"
            effect="plain"
            :type="row.isMitre ? 'primary' : 'warning'"
          >
            {{ row.framework }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('colTechnique')" min-width="240">
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-primary)">{{ row.name }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colHits')" width="120" align="right">
        <template #default="{ row }">
          <span class="font-semibold tabular-nums" style="color: var(--text-primary)">
            {{ formatNumber(row.count) }}
          </span>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
