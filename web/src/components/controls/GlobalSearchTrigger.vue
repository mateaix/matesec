<script setup lang="ts">
import { Search } from '@element-plus/icons-vue'
import { useI18n } from '../../i18n'

const emit = defineEmits<{
  open: []
}>()

const { t } = useI18n()
</script>

<template>
  <button
    type="button"
    class="toolbar-trigger-btn gateway-link hidden sm:inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
    :aria-label="t('cmdPaletteHint')"
    @click="emit('open')"
  >
    <el-icon :size="13" class="opacity-80"><Search /></el-icon>
    <span class="search-trigger-text opacity-80">{{ t('cmdPaletteHint') }}</span>
    <kbd
      class="font-mono-tech text-[10px] px-1.5 py-0.5 rounded border leading-none opacity-75"
      style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
    >
      ⌘K
    </kbd>
  </button>
</template>
