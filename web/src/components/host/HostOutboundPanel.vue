<script setup lang="ts">
import { computed, ref } from 'vue'
import { Search } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import type { TelemetryOutbound, TelemetryProcessFanout } from '../../transport/adapter'
import { formatHostDateTime, formatHostTimeCompact, localizeConnReason } from '../../utils/hostI18n'
import { useI18n } from '../../i18n'

const props = defineProps<{
  outbound: TelemetryOutbound[]
  summary: TelemetryProcessFanout[]
  egressPort: number
  updatedAtMs?: number
}>()

const emit = defineEmits<{
  trust: [payload: { kind: 'process' | 'port' | 'process_port'; value: string; note?: string }]
  kill: [payload: { pid: number; process: string }]
}>()

const PROTECTED_PROCS = new Set([
  'launchd', 'windowserver', 'loginwindow', 'kernel_task', 'sshd',
  'systemd', 'init', 'matesec-cli', 'matesec-hub', 'rapportd', 'controlce',
])

function canKillConn(row: TelemetryOutbound): boolean {
  const pid = Number(row.pid)
  if (!Number.isFinite(pid) || pid <= 1 || row.via_egress) return false
  return !PROTECTED_PROCS.has(row.process.trim().toLowerCase())
}

const { t } = useI18n()

type ConnFilter = 'all' | 'risky' | 'inbound' | 'egress'
const filter = ref<ConnFilter>('all')
const search = ref('')

const counts = computed(() => ({
  all: props.outbound.length,
  risky: props.outbound.filter((o) => o.risk !== 'normal').length,
  inbound: props.outbound.filter((o) => o.direction === 'inbound').length,
  egress: props.outbound.filter((o) => o.via_egress).length,
}))

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.outbound.filter((o) => {
    if (filter.value === 'risky' && o.risk === 'normal') return false
    if (filter.value === 'inbound' && o.direction !== 'inbound') return false
    if (filter.value === 'egress' && !o.via_egress) return false
    if (!q) return true
    return (
      o.process.toLowerCase().includes(q) ||
      o.remote_ip.toLowerCase().includes(q) ||
      String(o.remote_port).includes(q) ||
      String(o.local_port).includes(q) ||
      o.risk_reason.toLowerCase().includes(q)
    )
  })
})

function maxPeers(): number {
  return Math.max(1, ...props.summary.map((s) => s.peer_count))
}

function connRiskType(risk: string): 'danger' | 'warning' | 'info' | 'success' {
  if (risk === 'critical' || risk === 'high') return 'danger'
  if (risk === 'medium') return 'warning'
  return 'success'
}

function connRiskLabel(risk: string): string {
  if (risk === 'critical') return t('hostRiskCritical')
  if (risk === 'high') return t('hostRiskHigh')
  if (risk === 'medium') return t('hostRiskMedium')
  return t('hostRiskSafe')
}
</script>

<template>
  <div class="grid grid-cols-1 2xl:grid-cols-12 gap-4 items-stretch">
    <!-- Process Outbound Fan-Out Ranking -->
    <div class="2xl:col-span-4">
      <SectionPanel :title="t('hostFanoutTitle')" :subtitle="t('hostFanoutSubtitle')" padded class="h-full">
        <template #actions>
          <span
            v-if="updatedAtMs"
            class="text-[11px] font-mono tabular-nums"
            style="color: var(--text-muted)"
            :title="formatHostDateTime(updatedAtMs)"
          >
            {{ formatHostTimeCompact(updatedAtMs) }}
          </span>
        </template>
        <div v-if="summary.length === 0" class="py-8 text-center text-xs" style="color: var(--text-muted)">
          {{ t('hostEmptyTable') }}
        </div>
        <div v-else class="space-y-2.5 max-h-[380px] overflow-y-auto soc-scroll pr-1">
          <div
            v-for="item in summary.slice(0, 12)"
            :key="`${item.process}-${item.pid}`"
            class="p-2.5 rounded-lg border space-y-1.5"
            style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="font-medium text-xs truncate" style="color: var(--text-primary)">{{ item.process }}</span>
                <span class="text-[10px] font-mono tabular-nums shrink-0" style="color: var(--text-muted)">#{{ item.pid }}</span>
                <el-tag v-if="item.exceeds_fanout" size="small" type="warning" effect="light" class="!h-4 !px-1 !text-[10px]">
                  {{ t('hostFanoutAlertBadge') }}
                </el-tag>
                <el-tag v-else-if="item.is_script_agent" size="small" type="info" effect="plain" class="!h-4 !px-1 !text-[10px]">
                  Agent/CLI
                </el-tag>
              </div>
              <span class="text-xs font-semibold tabular-nums shrink-0" :style="{ color: item.exceeds_fanout ? 'var(--el-color-warning)' : 'var(--text-primary)' }">
                {{ item.peer_count }} {{ t('hostPeersUnit') }}
              </span>
              <el-button
                v-if="item.exceeds_fanout || item.is_script_agent"
                size="small"
                type="success"
                text
                class="!px-1 !h-5 !text-[10px] !ml-0 shrink-0"
                @click="emit('trust', { kind: 'process', value: item.process, note: 'Trusted from outbound ranking' })"
              >
                {{ t('hostActionTrust') }}
              </el-button>
            </div>

            <div class="h-1.5 rounded-full overflow-hidden" style="background-color: var(--border-hairline)">
              <div
                class="h-full rounded-full transition-all"
                :style="{
                  width: `${Math.max(4, Math.round((item.peer_count / maxPeers()) * 100))}%`,
                  backgroundColor: item.exceeds_fanout ? '#f59e0b' : item.is_script_agent ? '#3b82f6' : '#10b981',
                }"
              />
            </div>

            <div class="flex items-center justify-between text-[11px]" style="color: var(--text-muted)">
              <span class="truncate font-mono">
                {{ t('hostPortsLabel') }}: {{ item.sample_ports.join(', ') || '-' }}
              </span>
              <span v-if="item.cleartext_count > 0" class="text-amber-500 shrink-0 tabular-nums">
                HTTP: {{ item.cleartext_count }}
              </span>
            </div>
          </div>
        </div>
      </SectionPanel>
    </div>

    <!-- Live Inbound & Outbound Active Connections -->
    <div class="2xl:col-span-8">
      <SectionPanel
        :title="t('hostConnsTitle')"
        :subtitle="t('hostConnsSubtitle', { port: egressPort })"
        padded
        class="h-full"
      >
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
                :type="filter === 'risky' ? 'warning' : 'default'"
                :text="filter !== 'risky'"
                class="!px-2 !h-7 !ml-0"
                @click="filter = 'risky'"
              >
                {{ t('hostFilterRisky') }} ({{ counts.risky }})
              </el-button>
              <el-button
                size="small"
                :type="filter === 'inbound' ? 'danger' : 'default'"
                :text="filter !== 'inbound'"
                class="!px-2 !h-7 !ml-0"
                @click="filter = 'inbound'"
              >
                {{ t('hostFilterInbound') }} ({{ counts.inbound }})
              </el-button>
              <el-button
                size="small"
                :type="filter === 'egress' ? 'success' : 'default'"
                :text="filter !== 'egress'"
                class="!px-2 !h-7 !ml-0"
                @click="filter = 'egress'"
              >
                {{ t('hostFilterEgress') }} ({{ counts.egress }})
              </el-button>
            </div>

            <el-input
              v-model="search"
              size="small"
              clearable
              :placeholder="t('hostConnsSearchPlaceholder')"
              :prefix-icon="Search"
              class="!w-44"
            />
          </div>
        </template>

        <el-table :data="filtered" size="small" max-height="380" class="w-full" :empty-text="t('hostEmptyTable')">
          <el-table-column :label="t('hostColDirection')" width="70">
            <template #default="{ row }">
              <el-tag
                size="small"
                :type="row.direction === 'inbound' ? 'danger' : 'info'"
                effect="plain"
              >
                {{ row.direction === 'inbound' ? t('hostDirInbound') : t('hostDirOutbound') }}
              </el-tag>
            </template>
          </el-table-column>

          <el-table-column :label="t('hostColRisk')" width="72">
            <template #default="{ row }">
              <el-tag :type="connRiskType(row.risk)" size="small" effect="light">
                {{ connRiskLabel(row.risk) }}
              </el-tag>
            </template>
          </el-table-column>

          <el-table-column :label="t('hostColProcess')" width="128" show-overflow-tooltip>
            <template #default="{ row }">
              <div class="truncate">
                <span class="font-medium" style="color: var(--text-primary)">{{ row.process }}</span>
                <span class="text-[11px] font-mono ml-1" style="color: var(--text-muted)">{{ row.pid }}</span>
              </div>
            </template>
          </el-table-column>

          <el-table-column :label="t('hostColEndpoint')" min-width="195" show-overflow-tooltip>
            <template #default="{ row }">
              <code class="text-xs font-mono tabular-nums" style="color: var(--text-primary)">
                :{{ row.local_port }} &rarr; {{ row.remote_ip }}:{{ row.remote_port }}
              </code>
            </template>
          </el-table-column>

          <el-table-column :label="t('hostColReason')" min-width="145" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="text-xs" style="color: var(--text-secondary)">{{ localizeConnReason(row.risk_reason, t) }}</span>
            </template>
          </el-table-column>

          <el-table-column :label="t('hostColObservedAt')" width="156" show-overflow-tooltip>
            <template #default="{ row }">
              <span
                class="text-xs font-mono tabular-nums whitespace-nowrap"
                style="color: var(--text-muted)"
                :title="formatHostDateTime(row.first_seen_ms || updatedAtMs)"
              >
                {{ formatHostTimeCompact(row.first_seen_ms || updatedAtMs) }}
              </span>
            </template>
          </el-table-column>

          <el-table-column :label="t('hostColActions')" width="116" align="right">
            <template #default="{ row }">
              <div class="inline-flex items-center gap-1 whitespace-nowrap">
                <el-button
                  v-if="row.risk !== 'normal'"
                  size="small"
                  type="success"
                  text
                  class="!px-1 !ml-0"
                  @click="emit('trust', { kind: 'process', value: row.process, note: 'Trusted from connection view' })"
                >
                  {{ t('hostActionTrust') }}
                </el-button>
                <el-button
                  v-if="row.risk !== 'normal' && canKillConn(row)"
                  size="small"
                  type="danger"
                  text
                  class="!px-1 !ml-0"
                  @click="emit('kill', { pid: Number(row.pid), process: row.process })"
                >
                  {{ t('hostActionKill') }}
                </el-button>
              </div>
            </template>
          </el-table-column>
        </el-table>
      </SectionPanel>
    </div>
  </div>
</template>
