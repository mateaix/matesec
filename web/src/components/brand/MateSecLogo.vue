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
const gradLeft = `${uid}-l`
const gradRight = `${uid}-r`
const gradFold = `${uid}-f`
</script>

<template>
  <div class="inline-flex items-center gap-2.5 min-w-0 select-none">
    <!-- Sculptural Interlocking Ribbon-M Monogram (borderless) -->
    <svg
      :width="size"
      :height="size"
      viewBox="0 0 36 36"
      fill="none"
      class="shrink-0"
      role="img"
      aria-label="MateSec"
    >
      <defs>
        <linearGradient :id="gradLeft" x1="4" y1="6" x2="20" y2="29" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#3b82f6" />
          <stop offset="1" stop-color="#1d4ed8" />
        </linearGradient>
        <linearGradient :id="gradRight" x1="32" y1="6" x2="17" y2="27" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#67e8f9" />
          <stop offset="0.48" stop-color="#38bdf8" />
          <stop offset="1" stop-color="#0284c7" />
        </linearGradient>
        <linearGradient :id="gradFold" x1="15" y1="15" x2="22" y2="25" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#0b1f4f" stop-opacity="0.42" />
          <stop offset="1" stop-color="#0b1f4f" stop-opacity="0" />
        </linearGradient>
      </defs>

      <!-- Left Cobalt Ribbon (vertical pillar folding smoothly into center valley) -->
      <path
        d="M6.5 29.5A2.5 2.5 0 0 1 4 27V9.4C4 7.1 6.75 5.9 8.45 7.45L19.6 17.65C20.5 18.48 20.5 19.9 19.6 20.73L16.35 23.7L10.5 18.35V27A2.5 2.5 0 0 1 8 29.5H6.5Z"
        :fill="`url(#${gradLeft})`"
      />
      <!-- Subtle depth shadow where right ribbon crosses over -->
      <path
        d="M15.1 22.55L18.1 19.8L20.35 17.65L18.2 15.7L14.3 20.9L15.1 22.55Z"
        :fill="`url(#${gradFold})`"
      />
      <!-- Right Electric Sky Ribbon (sweeping cleanly across the center fold) -->
      <path
        d="M29.5 29.5A2.5 2.5 0 0 0 32 27V9.4C32 7.1 29.25 5.9 27.55 7.45L16.3 17.75C15.4 18.58 15.4 20 16.3 20.82L18 22.38C18.92 23.22 20.34 23.22 21.26 22.38L25.5 18.5V27A2.5 2.5 0 0 0 28 29.5H29.5Z"
        :fill="`url(#${gradRight})`"
      />
    </svg>

    <!-- Single-tone Crisp Wordmark (lockup variant) -->
    <div v-if="variant === 'lockup'" class="min-w-0 leading-none">
      <div
        class="text-[16px] font-bold tracking-[-0.025em] truncate"
        style="color: var(--text-primary)"
      >
        MateSec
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
