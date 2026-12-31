<script setup lang="ts">
import { useI18n } from '../../i18n'
import type { NodeStatus } from '../../transport/adapter'

defineProps<{
  status: NodeStatus
}>()

const { t, formatNumber } = useI18n()
</script>

<template>
  <section class="surface-panel overflow-hidden grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5">
    <div class="px-5 py-4 hairline-b sm:border-b-0 hairline-e">
      <div class="text-[12px] font-medium" style="color: var(--text-muted)">{{ t('kpiRequests') }}</div>
      <div class="text-[26px] leading-tight font-semibold mt-1.5 tabular-nums" style="color: var(--text-primary)">
        {{ formatNumber(status.requestsTotal) }}
      </div>
      <div class="text-[12px] mt-1 tabular-nums" style="color: var(--text-muted)">
        {{ t('kpiAllowedSub', { count: formatNumber(status.allowedTotal) }) }}
      </div>
    </div>

    <div class="px-5 py-4 hairline-b sm:border-b-0 lg:hairline-e">
      <div class="text-[12px] font-medium" style="color: var(--text-muted)">{{ t('kpiTarpitted') }}</div>
      <div class="text-[26px] leading-tight font-semibold mt-1.5 tabular-nums" style="color: var(--status-tarpit)">
        {{ formatNumber(status.tarpittedTotal) }}
      </div>
      <div class="text-[12px] mt-1" style="color: var(--text-muted)">
        {{ t('kpiIsolatedSub') }}
      </div>
    </div>

    <div class="px-5 py-4 hairline-b lg:border-b-0 hairline-e">
      <div class="text-[12px] font-medium" style="color: var(--text-muted)">{{ t('kpiBlocked') }}</div>
      <div class="text-[26px] leading-tight font-semibold mt-1.5 tabular-nums" style="color: var(--status-block)">
        {{ formatNumber(status.blockedTotal) }}
      </div>
      <div class="text-[12px] mt-1 tabular-nums" style="color: var(--text-muted)">
        {{ t('kpiMcpSub', { count: formatNumber(status.mcpPoisoningBlocked) }) }}
      </div>
    </div>

    <div class="px-5 py-4 hairline-b lg:border-b-0 lg:hairline-e">
      <div class="text-[12px] font-medium" style="color: var(--text-muted)">{{ t('kpiHoneyLoot') }}</div>
      <div class="text-[26px] leading-tight font-semibold mt-1.5 tabular-nums" style="color: var(--status-honey)">
        {{ formatNumber(status.honeyLootHits) }}
      </div>
      <div class="text-[12px] mt-1 tabular-nums" style="color: var(--text-muted)">
        {{ t('kpiDlpSub', { count: formatNumber(status.dlpRedactionsTotal) }) }}
      </div>
    </div>

    <div class="px-5 py-4 col-span-2 sm:col-span-1">
      <div class="text-[12px] font-medium" style="color: var(--text-muted)">{{ t('kpiLatency') }}</div>
      <div class="text-[26px] leading-tight font-semibold mt-1.5 tabular-nums" style="color: var(--accent-text)">
        {{ formatNumber(status.avgDecisionUs) }}µs
      </div>
      <div class="text-[12px] mt-1 tabular-nums" style="color: var(--text-muted)">
        {{ t('kpiMaxLatency', { value: formatNumber(status.maxDecisionUs) }) }}
      </div>
    </div>
  </section>
</template>
