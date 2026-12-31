<script setup lang="ts">
import { computed, type Component } from 'vue'
import { Document, Odometer, Setting } from '@element-plus/icons-vue'
import { useI18n } from '../../../i18n'
import type { ConsoleView } from './types'

const props = defineProps<{
  activeView: ConsoleView
}>()

const emit = defineEmits<{
  select: [view: ConsoleView]
}>()

const { t } = useI18n()

const navItems = computed<{ id: ConsoleView; label: string; icon: Component }[]>(() => [
  { id: 'overview', label: t('navOverview'), icon: Odometer },
  { id: 'forensics', label: t('navForensics'), icon: Document },
  { id: 'policy', label: t('navPolicy'), icon: Setting },
])
</script>

<template>
  <nav
    class="flex lg:flex-col gap-1 px-3 py-2.5 lg:py-4 overflow-x-auto lg:overflow-x-visible lg:overflow-y-auto flex-1 min-h-0"
    :aria-label="t('brandName')"
  >
    <button
      v-for="item in navItems"
      :key="item.id"
      type="button"
      @click="emit('select', item.id)"
      class="gateway-link relative flex items-center gap-2.5 px-3 py-2 rounded-md text-[13px] font-medium whitespace-nowrap text-start shrink-0 lg:w-full"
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
      <span
        v-if="props.activeView === item.id"
        class="hidden lg:block absolute start-0 top-1.5 bottom-1.5 w-[3px] rounded-e"
        style="background-color: var(--accent)"
        aria-hidden="true"
      />
      <el-icon :size="16" class="shrink-0">
        <component :is="item.icon" />
      </el-icon>
      <span>{{ item.label }}</span>
    </button>
  </nav>
</template>
