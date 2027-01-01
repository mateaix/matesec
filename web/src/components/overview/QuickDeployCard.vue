<script setup lang="ts">
import { computed, ref } from 'vue'
import { ArrowDown, ArrowRight, CopyDocument, Key } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import type { ConsoleView } from '../layout/sidebar/types'
import { useI18n } from '../../i18n'

const emit = defineEmits<{
  navigate: [view: ConsoleView]
}>()

const { t } = useI18n()

const STORAGE_KEY = 'matesec.quickdeploy.collapsed'
const collapsed = ref<boolean>((() => {
  try {
    return window.localStorage.getItem(STORAGE_KEY) === '1'
  } catch {
    return false
  }
})())

function toggle() {
  collapsed.value = !collapsed.value
  try {
    window.localStorage.setItem(STORAGE_KEY, collapsed.value ? '1' : '0')
  } catch {
    // ignore storage errors
  }
}

const origin = computed(() =>
  typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:9443',
)

const steps = computed(() => [
  {
    id: 'proxy',
    title: t('qdStep1Title'),
    cmd: 'matesec-cli up --listen 0.0.0.0:8080 --upstream http://127.0.0.1:3000 --bundle bundles/default',
    action: null as ConsoleView | null,
  },
  {
    id: 'join',
    title: t('qdStep2Title'),
    cmd: `matesec-cli join --hub ${origin.value} --token <TOKEN>`,
    action: 'policy' as ConsoleView,
  },
  {
    id: 'guard',
    title: t('qdStep3Title'),
    cmd: `matesec-cli guard --tool read_file --args '{"path":"/etc/shadow"}'`,
    action: null as ConsoleView | null,
  },
])

async function copyCmd(cmd: string) {
  try {
    await navigator.clipboard.writeText(cmd)
    ElMessage.success(t('copiedSuccess'))
  } catch {
    ElMessage.info(cmd)
  }
}
</script>

<template>
  <SectionPanel :title="t('qdTitle')" :subtitle="t('qdSubtitle')" padded>
    <template #actions>
      <div class="flex items-center gap-2 flex-wrap">
        <el-tag size="small" type="success" effect="light">{{ t('qdBadgeOffline') }}</el-tag>
        <el-tag size="small" type="info" effect="light">{{ t('qdBadgeBinary') }}</el-tag>
        <el-button size="small" text @click="toggle">
          <el-icon class="me-1">
            <component :is="collapsed ? ArrowRight : ArrowDown" />
          </el-icon>
          <span>{{ collapsed ? t('qdExpand') : t('qdCollapse') }}</span>
        </el-button>
      </div>
    </template>

    <div v-if="!collapsed" class="grid grid-cols-1 lg:grid-cols-3 gap-3">
      <div
        v-for="(s, idx) in steps"
        :key="s.id"
        class="p-3 rounded-lg border flex flex-col justify-between gap-2.5"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="space-y-1.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[12.5px] font-semibold flex items-center gap-1.5" style="color: var(--text-primary)">
              <span
                class="w-5 h-5 rounded-full text-[11px] font-mono-tech inline-flex items-center justify-center shrink-0"
                style="background-color: var(--accent-soft); color: var(--accent-text)"
              >
                {{ idx + 1 }}
              </span>
              <span>{{ s.title }}</span>
            </span>
          </div>
          <div
            class="px-2.5 py-2 rounded border text-[11px] font-mono-tech break-all leading-relaxed"
            style="background-color: var(--bg-surface); border-color: var(--border-hairline); color: var(--text-primary)"
          >
            {{ s.cmd }}
          </div>
        </div>

        <div class="flex items-center justify-end gap-2">
          <el-button
            v-if="s.action"
            size="small"
            plain
            :icon="Key"
            @click="emit('navigate', s.action)"
          >
            {{ t('qdIssueTokenBtn') }}
          </el-button>
          <el-button size="small" type="primary" plain :icon="CopyDocument" @click="copyCmd(s.cmd)">
            {{ t('qdCopyBtn') }}
          </el-button>
        </div>
      </div>
    </div>
  </SectionPanel>
</template>
