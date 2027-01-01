<script setup lang="ts">
import { Delete, Refresh, SwitchButton } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { AgentNodeItem } from '../../transport/adapter'

defineProps<{
  agents: AgentNodeItem[]
}>()

const emit = defineEmits<{
  command: [agentId: string, type: 'RELOAD_BUNDLE' | 'PANIC_TOGGLE']
  remove: [agentId: string]
}>()

const { t, formatTime } = useI18n()

function isAgentOnline(lastHeartbeatMs: number): boolean {
  if (!lastHeartbeatMs) return false
  return Date.now() - lastHeartbeatMs < 60_000
}
</script>

<template>
  <SectionPanel :title="t('fleetTitle')" :subtitle="t('fleetSubtitle')">
    <el-table
      :data="agents"
      size="small"
      :empty-text="t('fleetEmpty')"
      style="width: 100%"
    >
      <el-table-column :label="t('colAgentId')" min-width="140">
        <template #default="{ row }">
          <span class="font-mono-tech font-medium" style="color: var(--text-primary)">{{ row.agentId }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colHostname')" min-width="140" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-secondary)">{{ row.hostname || t('notAvailable') }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colPlatform')" width="130">
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--text-muted)">
            {{ row.os || '-' }} / {{ row.arch || '-' }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colAgentBundle')" width="100">
        <template #default="{ row }">
          <span class="font-mono-tech" style="color: var(--accent-text)">
            {{ row.activeBundleVersion || t('notAvailable') }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colAgentMode')" width="100">
        <template #default="{ row }">
          <el-tag
            size="small"
            effect="light"
            :type="isAgentOnline(row.lastHeartbeatMs) ? 'success' : 'info'"
          >
            {{ isAgentOnline(row.lastHeartbeatMs) ? t('agentOnline') : t('agentStale') }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('colHeartbeat')" width="145" align="right">
        <template #default="{ row }">
          <span class="tabular-nums" style="color: var(--text-muted)">
            {{ formatTime(row.lastHeartbeatMs, true) }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colAction')" width="160" align="right">
        <template #default="{ row }">
          <el-tooltip :content="t('govNodeReloadTip')" placement="top">
            <el-button size="small" text :icon="Refresh" :title="t('govNodeReloadTip')" :aria-label="t('govNodeReloadTip')" @click="emit('command', row.agentId, 'RELOAD_BUNDLE')" />
          </el-tooltip>
          <el-tooltip :content="t('govNodePanicTip')" placement="top">
            <el-button size="small" text type="warning" :icon="SwitchButton" :title="t('govNodePanicTip')" :aria-label="t('govNodePanicTip')" @click="emit('command', row.agentId, 'PANIC_TOGGLE')" />
          </el-tooltip>
          <el-tooltip :content="t('govNodeDeleteTip')" placement="top">
            <el-button size="small" text type="danger" :icon="Delete" :title="t('govNodeDeleteTip')" :aria-label="t('govNodeDeleteTip')" @click="emit('remove', row.agentId)" />
          </el-tooltip>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
