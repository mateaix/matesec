<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from '../i18n'
import type { NodeStatus } from '../transport/adapter'

export type ConsoleView = 'overview' | 'forensics' | 'policy'

const props = defineProps<{
  activeView: ConsoleView
  status: NodeStatus
  modeLabel: string
  transportLabel: string
}>()

const emit = defineEmits<{
  select: [view: ConsoleView]
}>()

const { t, formatNumber } = useI18n()

const navItems = computed<{ id: ConsoleView; label: string }[]>(() => [
  { id: 'overview', label: t('navOverview') },
  { id: 'forensics', label: t('navForensics') },
  { id: 'policy', label: t('navPolicy') },
])
</script>

<template>
  <aside
    class="w-full lg:w-60 shrink-0 lg:sticky lg:top-0 lg:h-screen flex flex-col hairline-b lg:border-b-0 lg:hairline-e"
    style="background-color: var(--bg-surface)"
  >
    <!-- Brand -->
    <div class="px-5 py-4 lg:py-5 flex items-center justify-between gap-3 hairline-b">
      <div class="flex items-center gap-3 min-w-0">
        <div
          class="w-8 h-8 rounded-md flex items-center justify-center shrink-0"
          style="background-color: var(--accent-soft); color: var(--accent-text)"
        >
          <svg
            class="w-4.5 h-4.5 w-[18px] h-[18px]"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <path d="m9 12 2 2 4-4" />
          </svg>
        </div>
        <div class="min-w-0">
          <div class="text-sm font-semibold tracking-tight truncate" style="color: var(--text-primary)">
            {{ t('brandName') }}
          </div>
          <div class="text-[11px] leading-tight" style="color: var(--text-muted)">
            {{ t('brandSubtitle') }}
          </div>
        </div>
      </div>
    </div>

    <!-- Navigation -->
    <nav
      class="flex lg:flex-col gap-1 px-3 py-2.5 lg:py-4 overflow-x-auto lg:overflow-x-visible flex-1"
      :aria-label="t('brandName')"
    >
      <button
        v-for="item in navItems"
        :key="item.id"
        type="button"
        @click="emit('select', item.id)"
        class="gateway-link flex items-center gap-2.5 px-3 py-2 rounded-md text-[13px] font-medium whitespace-nowrap text-start shrink-0 lg:w-full"
        :style="
          props.activeView === item.id
            ? {
                backgroundColor: 'var(--accent-soft)',
                color: 'var(--accent-text)',
              }
            : {
                color: 'var(--text-secondary)',
              }
        "
        :aria-current="props.activeView === item.id ? 'page' : undefined"
      >
        <svg
          v-if="item.id === 'overview'"
          class="w-4 h-4 shrink-0"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="1.8"
          stroke-linecap="round"
          stroke-linejoin="round"
        >
          <rect x="3" y="3" width="7" height="9" rx="1" />
          <rect x="14" y="3" width="7" height="5" rx="1" />
          <rect x="14" y="12" width="7" height="9" rx="1" />
          <rect x="3" y="16" width="7" height="5" rx="1" />
        </svg>
        <svg
          v-else-if="item.id === 'forensics'"
          class="w-4 h-4 shrink-0"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="1.8"
          stroke-linecap="round"
          stroke-linejoin="round"
        >
          <path d="M3 12h4l3-8 4 16 3-8h4" />
        </svg>
        <svg
          v-else
          class="w-4 h-4 shrink-0"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="1.8"
          stroke-linecap="round"
          stroke-linejoin="round"
        >
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <path d="M12 8v4" />
          <path d="M12 16h.01" />
        </svg>
        <span>{{ item.label }}</span>
      </button>
    </nav>

    <!-- Bottom Runtime Summary (desktop only) -->
    <div class="hidden lg:block px-5 py-4 hairline-t space-y-2.5 text-xs">
      <div class="font-medium" style="color: var(--text-primary)">
        {{ t('sidebarStatusTitle') }}
      </div>
      <div class="space-y-1.5" style="color: var(--text-muted)">
        <div class="flex items-center justify-between gap-2">
          <span>{{ t('sidebarModeLabel') }}</span>
          <span
            class="font-medium truncate max-w-[115px]"
            :style="{ color: status.panicEnabled ? 'var(--status-block)' : 'var(--status-allow)' }"
          >
            {{ modeLabel }}
          </span>
        </div>
        <div class="flex items-center justify-between gap-2">
          <span>{{ t('sidebarBundleLabel') }}</span>
          <span class="font-mono-tech tabular-nums" style="color: var(--text-secondary)">
            v{{ status.bundleVersion }}
          </span>
        </div>
        <div class="flex items-center justify-between gap-2">
          <span>{{ t('sidebarAgentsLabel') }}</span>
          <span class="font-mono-tech tabular-nums" style="color: var(--text-secondary)">
            {{ formatNumber(status.agentCount) }}
          </span>
        </div>
        <div class="flex items-center justify-between gap-2">
          <span>{{ t('sidebarTransportLabel') }}</span>
          <span class="truncate max-w-[115px]" style="color: var(--text-secondary)">
            {{ transportLabel }}
          </span>
        </div>
      </div>
    </div>
  </aside>
</template>
