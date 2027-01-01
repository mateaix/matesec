<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Coin, Monitor, VideoPause, VideoPlay } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type {
  DesktopConfigItem,
  DesktopDaemonStatusItem,
  TransportAdapter,
} from '../../transport/adapter'

const props = defineProps<{
  adapter: TransportAdapter
}>()

const { t } = useI18n()

const isDesktop = computed(() => props.adapter.kind === 'tauri-ipc')
const daemonStatus = ref<DesktopDaemonStatusItem | null>(null)
const busy = ref(false)
const cfg = ref<DesktopConfigItem>({
  listen_addr: '127.0.0.1:18080',
  upstream_addr: '127.0.0.1:19000',
  bundle_path: 'bundles/default',
  hub_url: '',
  auto_start_daemon: false,
})

async function loadDesktop() {
  if (!isDesktop.value) return
  try {
    if (props.adapter.getDesktopConfig) {
      cfg.value = await props.adapter.getDesktopConfig()
    }
    if (props.adapter.getDesktopDaemonStatus) {
      daemonStatus.value = await props.adapter.getDesktopDaemonStatus()
    }
  } catch {
    // ignore outside Tauri shell
  }
}

async function startSidecar() {
  if (!props.adapter.startDesktopDaemon) return
  busy.value = true
  try {
    daemonStatus.value = await props.adapter.startDesktopDaemon(cfg.value)
    ElMessage.success(t('desktopStartedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    busy.value = false
  }
}

async function stopSidecar() {
  if (!props.adapter.stopDesktopDaemon) return
  busy.value = true
  try {
    daemonStatus.value = await props.adapter.stopDesktopDaemon()
    ElMessage.warning(t('desktopStoppedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    busy.value = false
  }
}

async function saveCfg() {
  if (!props.adapter.saveDesktopConfig) return
  busy.value = true
  try {
    cfg.value = await props.adapter.saveDesktopConfig(cfg.value)
    ElMessage.success(t('desktopSavedMsg'))
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    busy.value = false
  }
}

async function compactLocal() {
  if (!props.adapter.compactLocalStorage) return
  busy.value = true
  try {
    const res = await props.adapter.compactLocalStorage(50_000)
    ElMessage.success(res.message || 'OK')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  void loadDesktop()
})
</script>

<template>
  <SectionPanel :title="t('desktopBridgeTitle')" :subtitle="t('desktopBridgeSubtitle')">
    <template #actions>
      <el-tag size="small" :type="isDesktop ? 'success' : 'info'" effect="light">
        <el-icon class="me-1"><Monitor /></el-icon>
        <span>{{ isDesktop ? t('desktopModeNative') : t('desktopModeWeb') }}</span>
      </el-tag>
    </template>

    <div v-if="isDesktop" class="space-y-3">
      <div class="grid grid-cols-1 md:grid-cols-4 gap-2.5">
        <el-input v-model="cfg.listen_addr" size="small" class="font-mono-tech" placeholder="127.0.0.1:18080" />
        <el-input v-model="cfg.upstream_addr" size="small" class="font-mono-tech" placeholder="127.0.0.1:19000" />
        <el-input v-model="cfg.hub_url" size="small" class="font-mono-tech" :placeholder="t('desktopHubPlaceholder')" />
        <div class="flex items-center gap-2">
          <el-button size="small" type="primary" :loading="busy" @click="saveCfg">{{ t('saveBtn') }}</el-button>
          <el-button
            v-if="!daemonStatus?.running"
            size="small"
            type="success"
            plain
            :icon="VideoPlay"
            :loading="busy"
            @click="startSidecar"
          >
            {{ t('desktopStartBtn') }}
          </el-button>
          <el-button
            v-else
            size="small"
            type="warning"
            plain
            :icon="VideoPause"
            :loading="busy"
            @click="stopSidecar"
          >
            {{ t('desktopStopBtn') }}
          </el-button>
          <el-button size="small" plain :icon="Coin" :loading="busy" @click="compactLocal">
            WAL
          </el-button>
        </div>
      </div>
      <div class="text-[11.5px] font-mono-tech" style="color: var(--text-muted)">
        PID: {{ daemonStatus?.managed_pid ?? '—' }} · IPC: {{ daemonStatus?.socket_reachable ? 'OK' : 'offline' }} · CLI: {{ daemonStatus?.binary_path ?? '—' }}
      </div>
    </div>

    <div v-else class="text-[12px] flex items-center justify-between gap-2 flex-wrap" style="color: var(--text-secondary)">
      <span>{{ t('desktopWebHint') }}</span>
      <span class="font-mono-tech text-[11px]" style="color: var(--text-muted)">
        matesec-cli service print --target launchd
      </span>
    </div>
  </SectionPanel>
</template>
