<script setup lang="ts">
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { SecurityEvent } from '../../transport/adapter'

defineProps<{
  event: SecurityEvent
}>()

const { t, localizeAction } = useI18n()

function trim(value: string, max = 18): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value
}
</script>

<template>
  <SectionPanel :title="t('relationshipGraphTitle')" padded>
    <div class="w-full" dir="ltr">
      <svg
        class="w-full h-auto block rounded-lg"
        viewBox="0 0 640 248"
        preserveAspectRatio="xMidYMid meet"
        style="direction: ltr"
      >
        <defs>
          <pattern id="rel-dot-grid" width="20" height="20" patternUnits="userSpaceOnUse">
            <circle cx="2" cy="2" r="1" fill="var(--border-strong)" fill-opacity="0.3" />
          </pattern>
          <filter id="ms-risk-glow" x="-40%" y="-40%" width="180%" height="180%">
            <feDropShadow dx="0" dy="0" stdDeviation="6" flood-color="#ef4444" flood-opacity="0.45" />
          </filter>
          <marker id="rel-arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--border-strong)" />
          </marker>
          <marker id="rel-arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--accent-cyan)" />
          </marker>
        </defs>

        <!-- Subtle dot-grid backdrop -->
        <rect x="0" y="0" width="640" height="248" rx="8" fill="url(#rel-dot-grid)" />

        <!-- Links -->
        <line x1="94" y1="124" x2="178" y2="124" stroke="var(--border-strong)" stroke-width="1.8" marker-end="url(#rel-arr)" />
        <line x1="258" y1="124" x2="328" y2="124" stroke="var(--sev-critical)" stroke-width="1.8" marker-end="url(#rel-arr)" />
        <path d="M 412 124 C 446 124, 442 48, 474 48" fill="none" stroke="var(--accent-cyan)" stroke-width="1.6" marker-end="url(#rel-arr-blue)" />
        <line x1="412" y1="124" x2="474" y2="124" stroke="var(--accent-cyan)" stroke-width="1.6" marker-end="url(#rel-arr-blue)" />
        <path d="M 412 124 C 446 124, 442 200, 474 200" fill="none" stroke="var(--accent-cyan)" stroke-width="1.6" marker-end="url(#rel-arr-blue)" />

        <!-- Node: Session Actor -->
        <g transform="translate(58, 124)">
          <circle r="30" fill="var(--bg-surface)" stroke="var(--accent)" stroke-width="1.8" />
          <circle cx="0" cy="-7" r="6" fill="none" stroke="var(--text-primary)" stroke-width="1.8" />
          <path d="M -11 11 C -11 4, 11 4, 11 11" fill="none" stroke="var(--text-primary)" stroke-width="1.8" stroke-linecap="round" />
          <text y="48" text-anchor="middle" unicode-bidi="plaintext" font-size="11" font-weight="600" fill="var(--text-primary)">
            {{ trim(event.sessionId, 14) }}
          </text>
          <text y="63" text-anchor="middle" unicode-bidi="plaintext" font-size="10" fill="var(--text-muted)">
            {{ t('graphActorLabel') }}
          </text>
        </g>

        <!-- Node: MateSec Gateway -->
        <g transform="translate(218, 124)">
          <circle r="34" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="2" />
          <path d="M 0 -13 L 11 -7 V 3 C 11 9 6 13 0 15 C -6 13 -11 9 -11 3 V -7 Z" fill="none" stroke="var(--accent-text)" stroke-width="1.8" />
          <text y="52" text-anchor="middle" unicode-bidi="plaintext" font-size="11" font-weight="600" fill="var(--text-primary)">
            {{ t('graphGatewayLabel') }}
          </text>
        </g>

        <!-- Node: Central Threat Bubble (Glowing) -->
        <g transform="translate(370, 124)">
          <circle r="38" fill="var(--sev-critical-bg)" stroke="#ef4444" stroke-width="2.2" filter="url(#ms-risk-glow)" />
          <text y="-3" text-anchor="middle" unicode-bidi="plaintext" font-size="11" font-weight="700" fill="var(--sev-critical)">
            {{ t('graphThreatLabel') }}
          </text>
          <text y="13" text-anchor="middle" unicode-bidi="plaintext" font-size="10" fill="var(--text-secondary)">
            {{ trim(event.mitreTechnique || event.owaspLlm || localizeAction(event.action), 12) }}
          </text>
        </g>

        <!-- Target 1: Path / MCP Tool -->
        <g transform="translate(478, 22)">
          <rect width="150" height="52" rx="8" fill="var(--bg-surface)" stroke="var(--status-tarpit)" stroke-opacity="0.6" stroke-width="1.2" />
          <text x="12" y="21" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
            {{ t('graphTargetLabel') }}
          </text>
          <text x="12" y="38" unicode-bidi="plaintext" font-size="11" font-weight="600" fill="var(--text-primary)">
            {{ trim(event.mcpTool || event.path, 19) }}
          </text>
        </g>

        <!-- Target 2: Matched Rule -->
        <g transform="translate(478, 98)">
          <rect width="150" height="52" rx="8" fill="var(--bg-surface)" stroke="var(--accent)" stroke-opacity="0.6" stroke-width="1.2" />
          <text x="12" y="21" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
            {{ t('graphRuleLabel') }}
          </text>
          <text x="12" y="38" unicode-bidi="plaintext" font-size="11" font-weight="600" fill="var(--accent-text)">
            {{ trim(event.matchedRules[0] || t('notAvailable'), 19) }}
          </text>
        </g>

        <!-- Target 3: Outcome -->
        <g transform="translate(478, 174)">
          <rect width="150" height="52" rx="8" fill="var(--bg-surface)" stroke="var(--status-allow)" stroke-opacity="0.6" stroke-width="1.2" />
          <text x="12" y="21" unicode-bidi="plaintext" font-size="10.5" fill="var(--text-muted)">
            {{ t('graphOutcomeLabel') }}
          </text>
          <text x="12" y="38" unicode-bidi="plaintext" font-size="11" font-weight="600" fill="var(--text-primary)">
            {{ localizeAction(event.action) }}
          </text>
        </g>
      </svg>
    </div>
  </SectionPanel>
</template>
