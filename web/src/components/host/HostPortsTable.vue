<script setup lang="ts">
import { computed, ref } from 'vue'
import { Search } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import type { TelemetryListener } from '../../transport/adapter'
import { useI18n } from '../../i18n'

const props = defineProps<{
  listeners: TelemetryListener[]
}>()

const { t } = useI18n()

type FilterMode = 'all' | 'wildcard' | 'high' | 'loopback'
const filter = ref<FilterMode>('all')
const search = ref('')

const counts = computed(() => ({
  all: props.listeners.length,
  wildcard: props.listeners.filter((l) => l.exposure === 'wildcard').length,
  high: props.listeners.filter((l) => l.risk === 'high').length,
  loopback: props.listeners.filter((l) => l.exposure === 'loopback').length,
}))

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.listeners.filter((l) => {
    if (filter.value === 'wildcard' && l.exposure !== 'wildcard') return false
    if (filter.value === 'high' && l.risk !== 'high') return false
    if (filter.value === 'loopback' && l.exposure !== 'loopback') return false
    if (!q) return true
    return (
      l.process.toLowerCase().includes(q) ||
      String(l.port).includes(q) ||
      l.pid.includes(q) ||
      l.bind_addr.toLowerCase().includes(q) ||
      l.note.toLowerCase().includes(q)
    )
  })
})

function riskTagType(risk: string): 'danger' | 'warning' | 'success' {
  if (risk === 'high') return 'danger'
  if (risk === 'medium') return 'warning'
  return 'success'
}

function riskLabel(risk: string, isProtected: boolean): string {
  if (isProtected) return t('hostRiskProtected')
  if (risk === 'high') return t('hostRiskHigh')
  if (risk === 'medium') return t('hostRiskMedium')
  return t('hostRiskSafe')
}
</script>

<template>
  <SectionPanel :title="t('hostPortsTitle')" :subtitle="t('hostPortsSubtitle')" padded>
    <template #actions>
      <div class="flex flex-wrap items-center gap-2">
        <div class="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-lg" style="background-color: var(--bg-subtle)">
          <el-button
            size="small"
            :type="filter === 'all' ? 'primary' : 'default'"
            :text="filter !== 'all'"
            class="!px-2 !h-7 !ml-0"
            @click="filter = 'all'"
          >
            {{ t('hostFilterAll') }} ({{ counts.all }})
          </el-button>
          <el-button
            size="small"
            :type="filter === 'wildcard' ? 'danger' : 'default'"
            :text="filter !== 'wildcard'"
            class="!px-2 !h-7 !ml-0"
            @click="filter = 'wildcard'"
          >
            {{ t('hostFilterWildcard') }} ({{ counts.wildcard }})
          </el-button>
          <el-button
            size="small"
            :type="filter === 'high' ? 'warning' : 'default'"
            :text="filter !== 'high'"
            class="!px-2 !h-7 !ml-0"
            @click="filter = 'high'"
          >
            {{ t('hostFilterHighRisk') }} ({{ counts.high }})
          </el-button>
          <el-button
            size="small"
            :type="filter === 'loopback' ? 'primary' : 'default'"
            :text="filter !== 'loopback'"
            class="!px-2 !h-7 !ml-0"
            @click="filter = 'loopback'"
          >
            {{ t('hostFilterLoopback') }} ({{ counts.loopback }})
          </el-button>
        </div>

        <el-input
          v-model="search"
          size="small"
          clearable
          :placeholder="t('hostPortsSearchPlaceholder')"
          :prefix-icon="Search"
          class="!w-48"
        />
      </div>
    </template>

    <el-table :data="filtered" size="small" max-height="360" class="w-full" :empty-text="t('hostEmptyTable')">
      <el-table-column :label="t('hostColRisk')" width="112">
        <template #default="{ row }">
          <el-tag :type="riskTagType(row.risk)" size="small" effect="light">
            {{ riskLabel(row.risk, row.protected) }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('hostColBindPort')" width="160">
        <template #default="{ row }">
          <code
            class="px-2 py-0.5 rounded text-xs font-mono tabular-nums"
            style="background-color: var(--bg-subtle); color: var(--text-primary)"
          >
            {{ row.bind_addr }}:{{ row.port }}
          </code>
        </template>
      </el-table-column>

      <el-table-column :label="t('hostColExposure')" width="120">
        <template #default="{ row }">
          <el-tag
            size="small"
            :type="row.exposure === 'wildcard' ? 'danger' : 'info'"
            effect="plain"
          >
            {{ row.exposure === 'wildcard' ? t('hostExposureWildcard') : t('hostExposureLoopback') }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('hostColProcess')" min-width="160">
        <template #default="{ row }">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="font-medium truncate" style="color: var(--text-primary)">{{ row.process }}</span>
            <span class="text-[11px] font-mono tabular-nums shrink-0" style="color: var(--text-muted)">PID {{ row.pid }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column :label="t('hostColNote')" min-width="180">
        <template #default="{ row }">
          <span class="text-xs" style="color: var(--text-secondary)">{{ row.note }}</span>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
