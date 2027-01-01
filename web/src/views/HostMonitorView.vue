<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { CopyDocument, Lock, Refresh } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import HostPortsTable from '../components/host/HostPortsTable.vue'
import HostOutboundPanel from '../components/host/HostOutboundPanel.vue'
import HostIntegrityPanel from '../components/host/HostIntegrityPanel.vue'
import type { HostTelemetrySnapshot } from '../transport/adapter'
import { useI18n } from '../i18n'

const props = defineProps<{
  hosts: HostTelemetrySnapshot[]
}>()

const emit = defineEmits<{
  refresh: []
}>()

const { t, formatNumber } = useI18n()

const selectedHostname = ref<string>('')

watch(
  () => props.hosts,
  (list) => {
    if (!list.length) return
    if (!selectedHostname.value || !list.some((h) => h.hostname === selectedHostname.value)) {
      selectedHostname.value = list[0].hostname
    }
  },
  { immediate: true },
)

const activeHost = computed<HostTelemetrySnapshot | null>(() => {
  if (!props.hosts.length) return null
  return props.hosts.find((h) => h.hostname === selectedHostname.value) ?? props.hosts[0]
})

const wildcardCount = computed(() =>
  activeHost.value ? activeHost.value.listeners.filter((l) => l.exposure === 'wildcard').length : 0,
)
const riskyConnCount = computed(() =>
  activeHost.value ? activeHost.value.outbound.filter((o) => o.risk !== 'normal').length : 0,
)
const fanoutAlertCount = computed(() =>
  activeHost.value ? activeHost.value.outbound_summary.filter((s) => s.exceeds_fanout).length : 0,
)
const totalIntegrityFiles = computed(() => {
  if (!activeHost.value) return 0
  const ig = activeHost.value.integrity
  return ig.persistence_count + ig.shell_rc_count + ig.cred_dir_count
})
const untrustedCredHandles = computed(() =>
  activeHost.value
    ? activeHost.value.integrity.open_cred_handles.filter((h) => !h.trusted).length
    : 0,
)

const watchCmd = computed(() => {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:9443'
  return `matesec-cli watch-host --interval-secs 3 --hub ${origin} --egress-port 18123`
})

async function copyCmd() {
  try {
    await navigator.clipboard.writeText(watchCmd.value)
    ElMessage.success(t('copiedSuccess'))
  } catch {
    ElMessage.info(watchCmd.value)
  }
}
</script>

<template>
  <div class="space-y-4">
    <!-- Empty State -->
    <div
      v-if="!activeHost"
      class="rounded-xl border p-8 text-center space-y-4"
      style="background-color: var(--bg-surface); border-color: var(--border-hairline)"
    >
      <div class="space-y-1">
        <h2 class="text-base font-semibold" style="color: var(--text-primary)">
          {{ t('hostEmptyTitle') }}
        </h2>
        <p class="text-xs max-w-xl mx-auto" style="color: var(--text-secondary)">
          {{ t('hostEmptyDesc') }}
        </p>
      </div>
      <div
        class="inline-flex items-center gap-2 px-3 py-2 rounded-lg border font-mono text-xs max-w-full overflow-x-auto"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline); color: var(--text-primary)"
      >
        <span>{{ watchCmd }}</span>
        <el-button size="small" text :icon="CopyDocument" @click="copyCmd" />
      </div>
    </div>

    <template v-else>
      <!-- Host Header Bar -->
      <div
        class="rounded-xl border px-4 py-3 flex flex-wrap items-center justify-between gap-3"
        style="background-color: var(--bg-surface); border-color: var(--border-hairline)"
      >
        <div class="flex flex-wrap items-center gap-2.5 min-w-0">
          <span
            class="inline-block w-2.5 h-2.5 rounded-full shrink-0"
            :style="{ backgroundColor: activeHost.online ? '#10b981' : '#f59e0b' }"
          />
          <el-select
            v-if="hosts.length > 1"
            v-model="selectedHostname"
            size="small"
            class="!w-48"
          >
            <el-option v-for="h in hosts" :key="h.hostname" :label="h.hostname" :value="h.hostname" />
          </el-select>
          <span v-else class="text-sm font-semibold truncate" style="color: var(--text-primary)">
            {{ activeHost.hostname }}
          </span>

          <el-tag size="small" :type="activeHost.online ? 'success' : 'warning'" effect="light">
            {{ activeHost.online ? t('hostStatusOnline') : t('hostStatusStale') }}
            <span class="ml-1 tabular-nums opacity-80">{{ activeHost.age_secs ?? 0 }}s</span>
          </el-tag>
          <el-tag size="small" type="info" effect="plain">
            {{ activeHost.os }} / {{ activeHost.arch }}
          </el-tag>
          <el-tag
            v-if="activeHost.firewall_enabled !== null"
            size="small"
            :type="activeHost.firewall_enabled ? 'success' : 'danger'"
            effect="light"
          >
            <el-icon class="me-1" :size="11"><Lock /></el-icon>
            {{ activeHost.firewall_enabled ? t('hostFwEnabled') : t('hostFwDisabled') }}
          </el-tag>
          <el-tag size="small" type="info" effect="plain" class="tabular-nums">
            {{ t('hostEgressLabel') }} :{{ activeHost.egress_port }}
          </el-tag>
        </div>

        <el-button size="small" :icon="Refresh" @click="emit('refresh')">
          {{ t('hostRefreshBtn') }}
        </el-button>
      </div>

      <!-- 4 Compact KPI Cards -->
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div class="rounded-xl border p-3.5 space-y-1" style="background-color: var(--bg-surface); border-color: var(--border-hairline)">
          <div class="text-xs" style="color: var(--text-muted)">{{ t('hostKpiListeners') }}</div>
          <div class="flex items-baseline gap-2">
            <span class="text-2xl font-semibold tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(activeHost.listeners.length) }}
            </span>
            <span class="text-xs tabular-nums" :style="{ color: wildcardCount > 0 ? '#ef4444' : 'var(--text-muted)' }">
              {{ wildcardCount }} {{ t('hostKpiWildcardSub') }}
            </span>
          </div>
        </div>

        <div class="rounded-xl border p-3.5 space-y-1" style="background-color: var(--bg-surface); border-color: var(--border-hairline)">
          <div class="text-xs" style="color: var(--text-muted)">{{ t('hostKpiConnections') }}</div>
          <div class="flex items-baseline gap-2">
            <span class="text-2xl font-semibold tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(activeHost.outbound.length) }}
            </span>
            <span class="text-xs tabular-nums" :style="{ color: riskyConnCount > 0 ? '#f59e0b' : 'var(--text-muted)' }">
              {{ riskyConnCount }} {{ t('hostKpiRiskySub') }}
            </span>
          </div>
        </div>

        <div class="rounded-xl border p-3.5 space-y-1" style="background-color: var(--bg-surface); border-color: var(--border-hairline)">
          <div class="text-xs" style="color: var(--text-muted)">{{ t('hostKpiOutboundProcs') }}</div>
          <div class="flex items-baseline gap-2">
            <span class="text-2xl font-semibold tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(activeHost.outbound_summary.length) }}
            </span>
            <span class="text-xs tabular-nums" :style="{ color: fanoutAlertCount > 0 ? '#f59e0b' : 'var(--text-muted)' }">
              {{ fanoutAlertCount }} {{ t('hostKpiFanoutSub') }}
            </span>
          </div>
        </div>

        <div class="rounded-xl border p-3.5 space-y-1" style="background-color: var(--bg-surface); border-color: var(--border-hairline)">
          <div class="text-xs" style="color: var(--text-muted)">{{ t('hostKpiIntegrity') }}</div>
          <div class="flex items-baseline gap-2">
            <span class="text-2xl font-semibold tabular-nums" style="color: var(--text-primary)">
              {{ formatNumber(totalIntegrityFiles) }}
            </span>
            <span class="text-xs tabular-nums" :style="{ color: untrustedCredHandles > 0 ? '#ef4444' : 'var(--text-muted)' }">
              {{ untrustedCredHandles }} {{ t('hostKpiHandleAlertSub') }}
            </span>
          </div>
        </div>
      </div>

      <!-- Inbound Listening Ports -->
      <HostPortsTable :listeners="activeHost.listeners" />

      <!-- Outbound Fan-Out & Live Inbound/Outbound Connections -->
      <HostOutboundPanel
        :outbound="activeHost.outbound"
        :summary="activeHost.outbound_summary"
        :egress-port="activeHost.egress_port"
      />

      <!-- Metadata-Only Persistence & Credential Baseline -->
      <HostIntegrityPanel :integrity="activeHost.integrity" />
    </template>
  </div>
</template>
