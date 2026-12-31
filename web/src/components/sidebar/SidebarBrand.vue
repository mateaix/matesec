<script setup lang="ts">
import { useI18n } from '../../i18n'

const { t } = useI18n()
</script>

<template>
  <div class="h-16 shrink-0 px-5 flex items-center gap-3 hairline-b box-border">
    <div
      class="w-8 h-8 rounded-md flex items-center justify-center shrink-0"
      style="background-color: var(--accent-soft); color: var(--accent-text)"
    >
      <svg
        class="w-[18px] h-[18px]"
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
      <div class="text-sm font-semibold leading-tight tracking-tight truncate" style="color: var(--text-primary)">
        {{ t('brandName') }}
      </div>
      <div class="text-[11px] leading-tight mt-0.5 truncate" style="color: var(--text-muted)">
        {{ t('brandSubtitle') }}
      </div>
    </div>
  </div>
</template>
