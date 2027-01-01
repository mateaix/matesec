<script setup lang="ts">
import { Aim, Cpu, Document, Expand, Fold, Monitor, Odometer, Setting } from '@element-plus/icons-vue'
import SidebarStatus from './SidebarStatus.vue'
import type { ConsoleView } from './types'
import { useI18n } from '../../../i18n'
import type { NodeStatus } from '../../../transport/adapter'

export type { ConsoleView }

const props = withDefaults(
  defineProps<{
    activeView: ConsoleView
    status: NodeStatus
    modeLabel: string
    transportLabel: string
    eventCount: number
    highRiskCount: number
    hostRiskCount?: number
    collapsed?: boolean
    inDrawer?: boolean
  }>(),
  {
    hostRiskCount: 0,
    collapsed: false,
    inDrawer: false,
  },
)

const emit = defineEmits<{
  select: [view: ConsoleView]
  toggleCollapse: []
}>()

const { t, formatNumber } = useI18n()

function onSelect(index: string) {
  emit('select', index as ConsoleView)
}
</script>

<template>
  <aside
    class="h-full flex flex-col shrink-0 transition-[width] duration-200"
    :class="[
      props.inDrawer ? 'w-full' : props.collapsed ? 'w-[64px]' : 'w-[228px]',
      props.inDrawer ? '' : 'hairline-e',
    ]"
    style="background-color: var(--bg-surface)"
  >
    <div class="flex flex-col flex-1 min-h-0 overflow-y-auto soc-scroll py-2">
      <el-menu
        :default-active="activeView"
        :collapse="props.collapsed && !props.inDrawer"
        :collapse-transition="false"
        class="soc-side-menu flex-1 !w-full"
        @select="onSelect"
      >
        <el-menu-item-group :title="props.collapsed && !props.inDrawer ? '' : t('navGroupOps')">
          <el-menu-item index="overview">
            <el-icon :size="16"><Odometer /></el-icon>
            <template #title>
              <span class="flex-1 truncate">{{ t('navOverview') }}</span>
            </template>
          </el-menu-item>

          <el-menu-item index="host">
            <el-icon :size="16"><Monitor /></el-icon>
            <template #title>
              <div class="flex items-center justify-between w-full min-w-0 gap-2">
                <span class="truncate">{{ t('navHostMonitor') }}</span>
                <el-tag
                  v-if="hostRiskCount > 0"
                  size="small"
                  round
                  type="warning"
                  effect="plain"
                  class="!h-5 !px-1.5 !text-[11px] tabular-nums shrink-0"
                  :style="activeView === 'host' ? { color: '#fff', borderColor: 'rgba(255,255,255,0.35)', backgroundColor: 'rgba(255,255,255,0.16)' } : undefined"
                >
                  {{ formatNumber(hostRiskCount) }}
                </el-tag>
              </div>
            </template>
          </el-menu-item>

          <el-menu-item index="events">
            <el-icon :size="16"><Document /></el-icon>
            <template #title>
              <div class="flex items-center justify-between w-full min-w-0 gap-2">
                <span class="truncate">{{ t('navForensics') }}</span>
                <el-tag
                  v-if="eventCount > 0"
                  size="small"
                  round
                  effect="plain"
                  class="!h-5 !px-1.5 !text-[11px] tabular-nums shrink-0"
                  :style="activeView === 'events' ? { color: '#fff', borderColor: 'rgba(255,255,255,0.35)', backgroundColor: 'rgba(255,255,255,0.16)' } : undefined"
                >
                  {{ formatNumber(eventCount) }}
                </el-tag>
              </div>
            </template>
          </el-menu-item>

          <el-menu-item index="incident">
            <el-icon :size="16"><Aim /></el-icon>
            <template #title>
              <div class="flex items-center justify-between w-full min-w-0 gap-2">
                <span class="truncate">{{ t('navIncident') }}</span>
                <el-tag
                  v-if="highRiskCount > 0"
                  size="small"
                  round
                  type="danger"
                  effect="plain"
                  class="!h-5 !px-1.5 !text-[11px] tabular-nums shrink-0"
                  :style="activeView === 'incident' ? { color: '#fff', borderColor: 'rgba(255,255,255,0.35)', backgroundColor: 'rgba(255,255,255,0.16)' } : undefined"
                >
                  {{ formatNumber(highRiskCount) }}
                </el-tag>
              </div>
            </template>
          </el-menu-item>
        </el-menu-item-group>

        <el-menu-item-group :title="props.collapsed && !props.inDrawer ? '' : t('navGroupDefense')">
          <el-menu-item index="agents">
            <el-icon :size="16"><Cpu /></el-icon>
            <template #title>
              <span class="truncate">{{ t('navAgents') }}</span>
            </template>
          </el-menu-item>
          <el-menu-item index="policy">
            <el-icon :size="16"><Setting /></el-icon>
            <template #title>
              <span class="truncate">{{ t('navPolicy') }}</span>
            </template>
          </el-menu-item>
        </el-menu-item-group>
      </el-menu>
    </div>

    <SidebarStatus
      v-if="!props.collapsed || props.inDrawer"
      :status="status"
      :mode-label="modeLabel"
      :transport-label="transportLabel"
    />

    <!-- Desktop Collapse Toggle -->
    <div v-if="!props.inDrawer" class="shrink-0 hairline-t px-2 py-2 flex items-center" :class="props.collapsed ? 'justify-center' : 'justify-end'">
      <el-tooltip
        :content="props.collapsed ? t('sidebarExpand') : t('sidebarCollapse')"
        placement="right"
        :show-after="200"
      >
        <el-button
          text
          size="small"
          class="!px-2"
          :icon="props.collapsed ? Expand : Fold"
          :aria-label="props.collapsed ? t('sidebarExpand') : t('sidebarCollapse')"
          @click="emit('toggleCollapse')"
        />
      </el-tooltip>
    </div>
  </aside>
</template>
