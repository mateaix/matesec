<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { Aim, Cpu, Document, Odometer, Search, Setting, VideoPlay } from '@element-plus/icons-vue'
import { ThemeMoonIcon } from '../icons/ThemeIcons'
import SeverityTag from './SeverityTag.vue'
import { useI18n } from '../../i18n'
import { computeEventSeverity } from '../../utils/security'
import type { ConsoleView } from '../layout/sidebar/types'
import type { SecurityEvent } from '../../transport/adapter'

const props = defineProps<{
  events: SecurityEvent[]
}>()

const open = defineModel<boolean>({ required: true })

const emit = defineEmits<{
  navigate: [view: ConsoleView]
  investigate: [event: SecurityEvent]
  simulate: []
  toggleTheme: []
}>()

const { t } = useI18n()
const query = ref('')
const inputRef = ref<{ focus: () => void } | null>(null)

watch(open, (val) => {
  if (val) {
    query.value = ''
    nextTick(() => inputRef.value?.focus())
  }
})

const views = computed(() => [
  { id: 'overview' as ConsoleView, label: t('navOverview'), icon: Odometer },
  { id: 'events' as ConsoleView, label: t('navForensics'), icon: Document },
  { id: 'incident' as ConsoleView, label: t('navIncident'), icon: Aim },
  { id: 'agents' as ConsoleView, label: t('navAgents'), icon: Cpu },
  { id: 'policy' as ConsoleView, label: t('navPolicy'), icon: Setting },
])

const matchedViews = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return views.value
  return views.value.filter((v) => v.label.toLowerCase().includes(q) || v.id.includes(q))
})

const matchedEvents = computed(() => {
  const q = query.value.trim().toLowerCase()
  const list = q
    ? props.events.filter(
        (ev) =>
          ev.path.toLowerCase().includes(q) ||
          ev.sessionId.toLowerCase().includes(q) ||
          (ev.mcpTool ?? '').toLowerCase().includes(q) ||
          ev.matchedRules.some((r) => r.toLowerCase().includes(q)),
      )
    : props.events
  return list.slice(0, 6)
})

function pickView(view: ConsoleView) {
  emit('navigate', view)
  open.value = false
}

function pickEvent(ev: SecurityEvent) {
  emit('investigate', ev)
  open.value = false
}

function runAction(action: 'simulate' | 'theme') {
  if (action === 'simulate') emit('simulate')
  else emit('toggleTheme')
  open.value = false
}
</script>

<template>
  <el-dialog
    v-model="open"
    width="560px"
    :show-close="false"
    align-center
    class="!p-0"
  >
    <template #header>
      <div class="pt-1">
        <el-input
          ref="inputRef"
          v-model="query"
          size="large"
          clearable
          :prefix-icon="Search"
          :placeholder="t('cmdPalettePlaceholder')"
        />
      </div>
    </template>

    <div class="max-h-80 overflow-y-auto soc-scroll space-y-4">
      <div v-if="matchedViews.length">
        <div class="text-[11px] font-semibold px-2 mb-1.5" style="color: var(--text-muted)">
          {{ t('cmdGroupViews') }}
        </div>
        <button
          v-for="v in matchedViews"
          :key="v.id"
          type="button"
          class="gateway-link w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-[13px] text-start hover:bg-[var(--bg-hover)]"
          style="color: var(--text-primary)"
          @click="pickView(v.id)"
        >
          <el-icon :size="15" style="color: var(--accent-text)"><component :is="v.icon" /></el-icon>
          <span>{{ v.label }}</span>
        </button>
      </div>

      <div v-if="matchedEvents.length">
        <div class="text-[11px] font-semibold px-2 mb-1.5" style="color: var(--text-muted)">
          {{ t('cmdGroupEvents') }}
        </div>
        <button
          v-for="ev in matchedEvents"
          :key="ev.id"
          type="button"
          class="gateway-link w-full flex items-center justify-between gap-2 px-3 py-2 rounded-md text-[12.5px] text-start hover:bg-[var(--bg-hover)]"
          @click="pickEvent(ev)"
        >
          <span class="font-mono-tech truncate" style="color: var(--text-primary)">
            {{ ev.path }} <span style="color: var(--text-muted)">({{ ev.sessionId }})</span>
          </span>
          <SeverityTag :level="computeEventSeverity(ev)" />
        </button>
      </div>

      <div>
        <div class="text-[11px] font-semibold px-2 mb-1.5" style="color: var(--text-muted)">
          {{ t('cmdGroupActions') }}
        </div>
        <button
          type="button"
          class="gateway-link w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-[13px] text-start hover:bg-[var(--bg-hover)]"
          style="color: var(--text-primary)"
          @click="runAction('simulate')"
        >
          <el-icon :size="15" style="color: var(--accent-text)"><VideoPlay /></el-icon>
          <span>{{ t('simulateAttack') }}</span>
        </button>
        <button
          type="button"
          class="gateway-link w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-[13px] text-start hover:bg-[var(--bg-hover)]"
          style="color: var(--text-primary)"
          @click="runAction('theme')"
        >
          <el-icon :size="15" style="color: var(--accent-text)"><ThemeMoonIcon /></el-icon>
          <span>{{ t('toggleThemeAction') }}</span>
        </button>
      </div>

      <div
        v-if="!matchedViews.length && !matchedEvents.length && query.trim()"
        class="text-center py-4 text-[12.5px]"
        style="color: var(--text-muted)"
      >
        {{ t('cmdNoResults') }}
      </div>
    </div>
  </el-dialog>
</template>
