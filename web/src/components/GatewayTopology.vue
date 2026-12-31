<script setup lang="ts">
import { useI18n } from '../i18n'
import type { NodeStatus } from '../transport/adapter'

defineProps<{
  status: NodeStatus
}>()

const { t, formatNumber } = useI18n()
</script>

<template>
  <section class="surface-panel rounded-lg overflow-hidden">
    <div class="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-5 py-3.5 hairline-b">
      <div>
        <h2 class="text-sm font-semibold" style="color: var(--text-primary)">
          {{ t('topologyTitle') }}
        </h2>
        <p class="text-xs mt-0.5" style="color: var(--text-muted)">
          {{ t('topologyCaption') }}
        </p>
      </div>
      <div class="flex items-center gap-2 text-xs tabular-nums" style="color: var(--text-muted)">
        <span>{{ t('topoAvgLatencyLabel') }}</span>
        <span class="font-semibold font-mono-tech" style="color: var(--accent-text)">
          {{ formatNumber(status.avgDecisionUs) }}µs
        </span>
      </div>
    </div>

    <div class="px-3 py-4 md:px-5 md:py-5">
      <div class="w-full overflow-x-auto" dir="ltr">
        <svg
          class="w-full min-w-[680px] h-auto block"
          viewBox="0 0 980 236"
          preserveAspectRatio="xMidYMid meet"
          role="img"
          :aria-label="t('topologyTitle')"
          style="direction: ltr"
        >
          <defs>
            <marker id="ms-arrow-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--border-strong)" />
            </marker>
            <marker id="ms-arrow-allow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--status-allow)" />
            </marker>
            <marker id="ms-arrow-tarpit" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--status-tarpit)" />
            </marker>
            <marker id="ms-arrow-block" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--status-block)" />
            </marker>
          </defs>

          <!-- Connecting Flow Lines -->
          <path
            d="M 218 118 L 306 118"
            fill="none"
            stroke="var(--border-strong)"
            stroke-width="2"
            marker-end="url(#ms-arrow-neutral)"
          />
          <path
            d="M 594 118 C 642 118, 636 42, 688 42"
            fill="none"
            stroke="var(--status-allow)"
            stroke-width="1.8"
            stroke-opacity="0.82"
            marker-end="url(#ms-arrow-allow)"
          />
          <path
            d="M 594 118 L 688 118"
            fill="none"
            stroke="var(--status-tarpit)"
            stroke-width="1.8"
            stroke-opacity="0.82"
            marker-end="url(#ms-arrow-tarpit)"
          />
          <path
            d="M 594 118 C 642 118, 636 194, 688 194"
            fill="none"
            stroke="var(--status-block)"
            stroke-width="1.8"
            stroke-opacity="0.82"
            marker-end="url(#ms-arrow-block)"
          />

          <!-- Node 1: Ingress -->
          <g transform="translate(18, 70)">
            <rect
              width="200"
              height="96"
              rx="8"
              fill="var(--bg-subtle)"
              stroke="var(--border-strong)"
              stroke-width="1.2"
            />
            <rect x="0" y="0" width="4" height="96" rx="2" fill="var(--accent)" />
            <text x="18" y="30" text-anchor="start" unicode-bidi="plaintext" font-size="13" font-weight="600" fill="var(--text-primary)">
              {{ t('topoIngressTitle') }}
            </text>
            <text x="18" y="50" text-anchor="start" unicode-bidi="plaintext" font-size="11" fill="var(--text-muted)">
              {{ t('topoIngressSub') }}
            </text>
            <text x="18" y="78" text-anchor="start" font-size="18" font-weight="700" fill="var(--text-primary)" class="tabular-nums">
              {{ formatNumber(status.requestsTotal) }}
            </text>
            <text x="184" y="78" text-anchor="end" unicode-bidi="plaintext" font-size="11" fill="var(--text-muted)">
              {{ t('topoRequestsUnit') }}
            </text>
          </g>

          <!-- Node 2: L0-L3 Funnel -->
          <g transform="translate(314, 58)">
            <rect
              width="280"
              height="120"
              rx="8"
              fill="var(--bg-surface)"
              stroke="var(--accent)"
              stroke-width="1.5"
            />
            <rect x="0" y="0" width="280" height="4" rx="2" fill="var(--accent)" />
            <text x="18" y="32" text-anchor="start" unicode-bidi="plaintext" font-size="13.5" font-weight="650" fill="var(--text-primary)">
              {{ t('topoPipelineTitle') }}
            </text>
            <text x="18" y="52" text-anchor="start" unicode-bidi="plaintext" font-size="11" fill="var(--text-muted)">
              {{ t('topoPipelineSub') }}
            </text>

            <!-- 4 Stage Bars representing L0..L3 funnel -->
            <rect x="18" y="68" width="56" height="8" rx="3" fill="var(--accent)" fill-opacity="0.95" />
            <rect x="80" y="68" width="56" height="8" rx="3" fill="var(--accent)" fill-opacity="0.72" />
            <rect x="142" y="68" width="56" height="8" rx="3" fill="var(--accent)" fill-opacity="0.48" />
            <rect x="204" y="68" width="56" height="8" rx="3" fill="var(--accent)" fill-opacity="0.28" />

            <text x="18" y="99" text-anchor="start" unicode-bidi="plaintext" font-size="11.5" font-weight="600" fill="var(--accent-text)" class="tabular-nums">
              {{ t('topoPipelineLatency', { value: formatNumber(status.avgDecisionUs) }) }}
            </text>
            <text x="262" y="99" text-anchor="end" unicode-bidi="plaintext" font-size="11" fill="var(--text-muted)">
              {{ t('topoPipelineLayers') }}
            </text>
          </g>

          <!-- Branch 1: Upstream + DLP / MCP Guard -->
          <g transform="translate(696, 10)">
            <rect
              width="266"
              height="64"
              rx="8"
              fill="var(--status-allow-bg)"
              stroke="var(--status-allow)"
              stroke-opacity="0.48"
              stroke-width="1.2"
            />
            <text x="16" y="25" text-anchor="start" unicode-bidi="plaintext" font-size="12.5" font-weight="600" fill="var(--text-primary)">
              {{ t('topoUpstreamTitle') }}
            </text>
            <text x="16" y="45" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoUpstreamSub') }}
            </text>
            <text x="250" y="37" text-anchor="end" font-size="17" font-weight="700" fill="var(--status-allow)" class="tabular-nums">
              {{ formatNumber(status.allowedTotal) }}
            </text>
          </g>

          <!-- Branch 2: AI Tarpit + Honey-LOOT -->
          <g transform="translate(696, 86)">
            <rect
              width="266"
              height="64"
              rx="8"
              fill="var(--status-tarpit-bg)"
              stroke="var(--status-tarpit)"
              stroke-opacity="0.48"
              stroke-width="1.2"
            />
            <text x="16" y="25" text-anchor="start" unicode-bidi="plaintext" font-size="12.5" font-weight="600" fill="var(--text-primary)">
              {{ t('topoTarpitTitle') }}
            </text>
            <text x="16" y="45" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoTarpitSub') }}
            </text>
            <text x="250" y="37" text-anchor="end" font-size="17" font-weight="700" fill="var(--status-tarpit)" class="tabular-nums">
              {{ formatNumber(status.tarpittedTotal + status.honeyLootHits) }}
            </text>
          </g>

          <!-- Branch 3: Hard Block + Micro-Isolation -->
          <g transform="translate(696, 162)">
            <rect
              width="266"
              height="64"
              rx="8"
              fill="var(--status-block-bg)"
              stroke="var(--status-block)"
              stroke-opacity="0.48"
              stroke-width="1.2"
            />
            <text x="16" y="25" text-anchor="start" unicode-bidi="plaintext" font-size="12.5" font-weight="600" fill="var(--text-primary)">
              {{ t('topoBlockTitle') }}
            </text>
            <text x="16" y="45" text-anchor="start" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
              {{ t('topoBlockSub') }}
            </text>
            <text x="250" y="37" text-anchor="end" font-size="17" font-weight="700" fill="var(--status-block)" class="tabular-nums">
              {{ formatNumber(status.blockedTotal) }}
            </text>
          </g>
        </svg>
      </div>
    </div>
  </section>
</template>
