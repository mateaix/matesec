<script setup lang="ts">
import { computed } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import { countBySeverity } from '../../utils/security'
import type { NodeStatus, SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  status: NodeStatus
  events: SecurityEvent[]
}>()

const { t, formatNumber } = useI18n()

const sevCounts = computed(() => countBySeverity(props.events))
const totalEvents = computed(() => props.events.length)

const breakdown = computed(() => [
  { key: 'critical', label: t('sevCritical'), count: sevCounts.value.critical, color: 'var(--sev-critical)', bg: 'var(--sev-critical-bg)' },
  { key: 'high', label: t('sevHigh'), count: sevCounts.value.high, color: 'var(--sev-high)', bg: 'var(--sev-high-bg)' },
  { key: 'medium', label: t('sevMedium'), count: sevCounts.value.medium, color: 'var(--sev-medium)', bg: 'var(--sev-medium-bg)' },
  { key: 'low', label: t('sevLow'), count: sevCounts.value.low, color: 'var(--sev-low)', bg: 'var(--sev-low-bg)' },
])
</script>

<template>
  <SectionPanel :title="t('topologyTitle')" :subtitle="t('topologyCaption')">
    <template #actions>
      <el-tag size="small" effect="plain" type="primary" class="font-mono-tech tabular-nums">
        {{ t('topoAvgLatencyLabel') }} {{ formatNumber(status.avgDecisionUs) }}µs
      </el-tag>
    </template>

    <div class="p-4 space-y-4">
      <!-- Full-width Responsive Live Gateway Defense Pipeline SVG with subtle dot-grid -->
      <div class="w-full" dir="ltr">
        <svg
          class="w-full h-auto block rounded-lg"
          viewBox="0 0 860 228"
          preserveAspectRatio="xMidYMid meet"
          role="img"
          :aria-label="t('topologyTitle')"
          style="direction: ltr"
        >
          <defs>
            <pattern id="soc-dot-grid" width="20" height="20" patternUnits="userSpaceOnUse">
              <circle cx="2" cy="2" r="1" fill="var(--border-strong)" fill-opacity="0.32" />
            </pattern>
            <marker id="soc-arr-n" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--border-strong)" />
            </marker>
            <marker id="soc-arr-g" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--status-allow)" />
            </marker>
            <marker id="soc-arr-y" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--status-tarpit)" />
            </marker>
            <marker id="soc-arr-r" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--status-block)" />
            </marker>
          </defs>

          <!-- Subtle architectural dot-grid backdrop -->
          <rect x="0" y="0" width="860" height="228" rx="8" fill="url(#soc-dot-grid)" />

          <!-- Flow arrows -->
          <path d="M 196 114 L 266 114" fill="none" stroke="var(--border-strong)" stroke-width="2" marker-end="url(#soc-arr-n)" />
          <path d="M 526 114 C 566 114, 560 40, 602 40" fill="none" stroke="var(--status-allow)" stroke-width="1.8" stroke-opacity="0.9" marker-end="url(#soc-arr-g)" />
          <path d="M 526 114 L 602 114" fill="none" stroke="var(--status-tarpit)" stroke-width="1.8" stroke-opacity="0.9" marker-end="url(#soc-arr-y)" />
          <path d="M 526 114 C 566 114, 560 188, 602 188" fill="none" stroke="var(--status-block)" stroke-width="1.8" stroke-opacity="0.9" marker-end="url(#soc-arr-r)" />

          <!-- Ingress -->
          <g transform="translate(12, 68)">
            <rect width="184" height="92" rx="8" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.2" />
            <rect x="0" y="0" width="4" height="92" rx="2" fill="var(--accent)" />
            <text x="16" y="29" text-anchor="start" unicode-bidi="plaintext" font-size="12.5" font-weight="600" fill="var(--text-primary)">
              {{ t('topoIngressTitle') }}
            </text>
            <text x="16" y="48" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoIngressSub') }}
            </text>
            <text x="16" y="75" text-anchor="start" font-size="18" font-weight="700" fill="var(--text-primary)" class="tabular-nums">
              {{ formatNumber(status.requestsTotal) }}
            </text>
            <text x="168" y="75" text-anchor="end" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoRequestsUnit') }}
            </text>
          </g>

          <!-- Inspection Engine -->
          <g transform="translate(274, 56)">
            <rect width="252" height="116" rx="8" fill="var(--bg-surface)" stroke="var(--accent)" stroke-width="1.6" />
            <rect x="0" y="0" width="252" height="4" rx="2" fill="var(--accent)" />
            <text x="16" y="31" text-anchor="start" unicode-bidi="plaintext" font-size="13" font-weight="650" fill="var(--text-primary)">
              {{ t('topoPipelineTitle') }}
            </text>
            <text x="16" y="50" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoPipelineSub') }}
            </text>
            <rect x="16" y="65" width="50" height="8" rx="3" fill="var(--accent)" fill-opacity="0.95" />
            <rect x="72" y="65" width="50" height="8" rx="3" fill="var(--accent)" fill-opacity="0.72" />
            <rect x="128" y="65" width="50" height="8" rx="3" fill="var(--accent-cyan)" fill-opacity="0.64" />
            <rect x="184" y="65" width="50" height="8" rx="3" fill="var(--accent-cyan)" fill-opacity="0.34" />
            <text x="16" y="96" text-anchor="start" unicode-bidi="plaintext" font-size="11.5" font-weight="600" fill="var(--accent-text)" class="tabular-nums">
              {{ t('topoPipelineLatency', { value: formatNumber(status.avgDecisionUs) }) }}
            </text>
            <text x="236" y="96" text-anchor="end" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoPipelineLayers') }}
            </text>
          </g>

          <!-- Branch Allow (opaque fill so dot-grid never muddies background) -->
          <g transform="translate(610, 10)">
            <rect width="238" height="60" rx="8" fill="var(--topo-allow-fill)" stroke="var(--status-allow)" stroke-opacity="0.65" stroke-width="1.3" />
            <text x="14" y="24" text-anchor="start" unicode-bidi="plaintext" font-size="12" font-weight="600" fill="var(--text-primary)">
              {{ t('topoUpstreamTitle') }}
            </text>
            <text x="14" y="42" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-secondary)" fill-opacity="0.88">
              {{ t('topoUpstreamSub') }}
            </text>
            <text x="224" y="36" text-anchor="end" font-size="17" font-weight="700" fill="var(--status-allow)" class="tabular-nums">
              {{ formatNumber(status.allowedTotal) }}
            </text>
          </g>

          <!-- Branch Decoy -->
          <g transform="translate(610, 84)">
            <rect width="238" height="60" rx="8" fill="var(--topo-tarpit-fill)" stroke="var(--status-tarpit)" stroke-opacity="0.65" stroke-width="1.3" />
            <text x="14" y="24" text-anchor="start" unicode-bidi="plaintext" font-size="12" font-weight="600" fill="var(--text-primary)">
              {{ t('topoTarpitTitle') }}
            </text>
            <text x="14" y="42" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-secondary)" fill-opacity="0.88">
              {{ t('topoTarpitSub') }}
            </text>
            <text x="224" y="36" text-anchor="end" font-size="17" font-weight="700" fill="var(--status-tarpit)" class="tabular-nums">
              {{ formatNumber(status.tarpittedTotal + status.honeyLootHits) }}
            </text>
          </g>

          <!-- Branch Block -->
          <g transform="translate(610, 158)">
            <rect width="238" height="60" rx="8" fill="var(--topo-block-fill)" stroke="var(--status-block)" stroke-opacity="0.65" stroke-width="1.3" />
            <text x="14" y="24" text-anchor="start" unicode-bidi="plaintext" font-size="12" font-weight="600" fill="var(--text-primary)">
              {{ t('topoBlockTitle') }}
            </text>
            <text x="14" y="42" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-secondary)" fill-opacity="0.88">
              {{ t('topoBlockSub') }}
            </text>
            <text x="224" y="36" text-anchor="end" font-size="17" font-weight="700" fill="var(--status-block)" class="tabular-nums">
              {{ formatNumber(status.blockedTotal) }}
            </text>
          </g>
        </svg>
      </div>

      <!-- Horizontal 4-column Severity Breakdown Bar (zero overlap at all viewports) -->
      <div class="pt-3 hairline-t flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-baseline gap-2">
          <span class="text-[12.5px] font-medium" style="color: var(--text-muted)">
            {{ t('threatActivityTitle') }}
          </span>
          <span class="text-[16px] font-bold tabular-nums" style="color: var(--text-primary)">
            {{ formatNumber(totalEvents) }}
          </span>
          <span class="text-[11px]" style="color: var(--text-muted)">
            {{ t('topThreatsUnit') }}
          </span>
        </div>

        <div class="flex flex-wrap items-center gap-2.5">
          <div
            v-for="item in breakdown"
            :key="item.key"
            class="flex items-center gap-2 px-3 py-1.5 rounded-md border text-[12px]"
            :style="{ backgroundColor: item.bg, borderColor: 'transparent' }"
          >
            <span class="w-2 h-2 rounded-full shrink-0" :style="{ backgroundColor: item.color }" />
            <span style="color: var(--text-secondary)">{{ item.label }}</span>
            <span class="font-bold tabular-nums" :style="{ color: item.color }">
              {{ formatNumber(item.count) }}
            </span>
          </div>
        </div>
      </div>
    </div>
  </SectionPanel>
</template>
