<script setup lang="ts">
import { computed, type Component } from 'vue'
import { Aim, Cpu, Document, Menu, Monitor, Odometer, Setting } from '@element-plus/icons-vue'
import MateSecLogo from '../brand/MateSecLogo.vue'
import HeaderToolbar from './HeaderToolbar.vue'
import type { ConsoleView } from './sidebar/types'
import { useI18n } from '../../i18n'

defineProps<{
  activeView: ConsoleView
  simulating: boolean
}>()

const emit = defineEmits<{
  select: [view: ConsoleView]
  simulate: []
  openSearch: []
  openMobileNav: []
}>()

const { t } = useI18n()

const navItems = computed<{ id: ConsoleView; label: string; icon: Component }[]>(() => [
  { id: 'overview', label: t('navOverview'), icon: Odometer },
  { id: 'host', label: t('navHostMonitor'), icon: Monitor },
  { id: 'events', label: t('navForensics'), icon: Document },
  { id: 'incident', label: t('navIncident'), icon: Aim },
  { id: 'agents', label: t('navAgents'), icon: Cpu },
  { id: 'policy', label: t('navPolicy'), icon: Setting },
])

function onSelect(index: string) {
  emit('select', index as ConsoleView)
}
</script>

<template>
  <div
    class="w-full h-full px-3 md:px-5 flex items-center justify-between gap-2 md:gap-4 hairline-b box-border"
    style="background-color: var(--bg-surface)"
  >
    <div class="flex items-center gap-2 md:gap-3 min-w-0">
      <!-- Mobile Hamburger Trigger -->
      <el-button
        class="lg:!hidden !p-2 !h-8 !w-8 shrink-0"
        size="small"
        text
        :icon="Menu"
        :aria-label="t('navOverview')"
        @click="emit('openMobileNav')"
      />

      <div class="shrink-0 flex items-center">
        <MateSecLogo variant="lockup" :size="28" :subtitle="t('brandSubtitle')" class="!hidden sm:!inline-flex" />
        <MateSecLogo variant="mark" :size="28" class="!inline-flex sm:!hidden" />
      </div>

      <span
        class="hidden lg:block h-6 w-px shrink-0"
        style="background-color: var(--border-hairline)"
        aria-hidden="true"
      />

      <!-- Force !hidden below lg so Element Plus .el-menu--horizontal flex never leaks onto mobile -->
      <el-menu
        mode="horizontal"
        :default-active="activeView"
        :ellipsis="false"
        class="!hidden lg:!flex soc-top-menu shrink-0"
        @select="onSelect"
      >
        <el-menu-item
          v-for="item in navItems"
          :key="item.id"
          :index="item.id"
        >
          <el-icon :size="15" class="me-1 2xl:me-1.5">
            <component :is="item.icon" />
          </el-icon>
          <span>{{ item.label }}</span>
        </el-menu-item>
      </el-menu>
    </div>

    <div class="shrink-0">
      <HeaderToolbar
        :simulating="simulating"
        @simulate="emit('simulate')"
        @open-search="emit('openSearch')"
      />
    </div>
  </div>
</template>
