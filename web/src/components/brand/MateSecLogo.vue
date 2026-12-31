<script setup lang="ts">
import { useId } from 'vue'

withDefaults(
  defineProps<{
    variant?: 'mark' | 'lockup'
    size?: number
    subtitle?: string
  }>(),
  {
    variant: 'mark',
    size: 32,
    subtitle: '',
  },
)

const uid = useId()
const gradFrame = `${uid}-frame`
const gradLeft = `${uid}-left`
const gradRight = `${uid}-right`
</script>

<template>
  <div class="inline-flex items-center gap-2.5 min-w-0 select-none">
    <!-- Hex-Gate M Geometric Mark -->
    <svg
      :width="size"
      :height="size"
      viewBox="0 0 40 40"
      fill="none"
      class="shrink-0"
      role="img"
      aria-label="MateSec"
    >
      <defs>
        <linearGradient :id="gradFrame" x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="var(--bg-subtle)" />
          <stop offset="1" stop-color="var(--bg-surface)" />
        </linearGradient>
        <linearGradient :id="gradLeft" x1="10" y1="12" x2="20" y2="27" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#2563eb" />
          <stop offset="1" stop-color="#1d4ed8" />
        </linearGradient>
        <linearGradient :id="gradRight" x1="20" y1="12" x2="30" y2="27" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#60a5fa" />
          <stop offset="1" stop-color="#38bdf8" />
        </linearGradient>
      </defs>

      <!-- Chamfered 8-sided shield-gate frame -->
      <path
        d="M11 3.5H29L36.5 11V24L20 36.5L3.5 24V11L11 3.5Z"
        :fill="`url(#${gradFrame})`"
        stroke="var(--accent)"
        stroke-opacity="0.55"
        stroke-width="1.6"
      />
      <!-- Safe primary channel (left Cobalt pillar + fold) -->
      <path
        d="M10.5 26.5V12.5L20 20.5V25.5L14.5 20.8V26.5H10.5Z"
        :fill="`url(#${gradLeft})`"
      />
      <!-- Active deflection wing (right Electric Sky fold) -->
      <path
        d="M29.5 26.5V12.5L20 20.5V25.5L25.5 20.8V26.5H29.5Z"
        :fill="`url(#${gradRight})`"
      />
      <!-- Sub-millisecond inspection core diamond -->
      <path
        d="M20 9.5L23 12.5L20 15.5L17 12.5L20 9.5Z"
        fill="var(--text-primary)"
      />
    </svg>

    <!-- Typographic Wordmark (lockup variant) -->
    <div v-if="variant === 'lockup'" class="min-w-0 leading-none">
      <div class="text-[15px] font-bold tracking-[-0.02em] truncate">
        <span style="color: var(--text-primary)">Mate</span><span style="color: var(--accent-text)">Sec</span>
      </div>
      <div
        v-if="subtitle"
        class="text-[11px] leading-tight mt-0.5 truncate font-normal"
        style="color: var(--text-muted)"
      >
        {{ subtitle }}
      </div>
    </div>
  </div>
</template>
