<script setup lang="ts">
import { ref } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { NodeStatus } from '../../transport/adapter'

defineProps<{
  status: NodeStatus
}>()

const emit = defineEmits<{
  reload: [path: string]
  broadcast: []
}>()

const { t, formatNumber } = useI18n()
const bundlePath = ref('bundles/default')
</script>

<template>
  <SectionPanel :title="t('policyBundleTitle')" :subtitle="t('policyBundleSubtitle')" padded>
    <div class="space-y-4">
      <div class="grid grid-cols-2 gap-3 text-[12px]">
        <div>
          <div style="color: var(--text-muted)">{{ t('activeVersionLabel') }}</div>
          <div class="font-mono-tech font-semibold mt-0.5" style="color: var(--text-primary)">
            {{ status.bundleId }} v{{ status.bundleVersion }}
          </div>
        </div>
        <div>
          <div style="color: var(--text-muted)">{{ t('policyReloadsLabel') }}</div>
          <div class="font-mono-tech font-semibold mt-0.5 tabular-nums" style="color: var(--text-primary)">
            {{ formatNumber(status.policyReloads) }}
          </div>
        </div>
        <div class="col-span-2">
          <div style="color: var(--text-muted)">{{ t('activeEtagLabel') }}</div>
          <div class="font-mono-tech mt-0.5 break-all" style="color: var(--accent-text)">
            {{ status.bundleEtag || t('notAvailable') }}
          </div>
        </div>
        <div class="col-span-2">
          <div style="color: var(--text-muted)">{{ t('verifyingKeyLabel') }}</div>
          <div class="font-mono-tech mt-0.5 break-all text-[11px]" style="color: var(--text-secondary)">
            {{ status.verifyingKeyHex || t('notAvailable') }}
          </div>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2 pt-3 hairline-t">
        <el-input
          v-model="bundlePath"
          size="small"
          class="flex-1 min-w-[180px]"
          :placeholder="t('bundlePlaceholder')"
        />
        <el-button type="primary" size="small" @click="emit('reload', bundlePath)">
          {{ t('hotReload') }}
        </el-button>
        <el-button size="small" @click="emit('broadcast')">
          {{ t('broadcastReload') }}
        </el-button>
      </div>
    </div>
  </SectionPanel>
</template>
