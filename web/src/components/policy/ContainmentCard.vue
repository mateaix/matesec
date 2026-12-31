<script setup lang="ts">
import { ref } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { NodeStatus } from '../../transport/adapter'

defineProps<{
  status: NodeStatus
}>()

const emit = defineEmits<{
  isolate: [sessionId: string]
  togglePanic: []
}>()

const { t } = useI18n()
const isolateId = ref('')

function submitIsolate() {
  const sid = isolateId.value.trim()
  if (!sid) return
  emit('isolate', sid)
  isolateId.value = ''
}
</script>

<template>
  <SectionPanel :title="t('containmentTitle')" :subtitle="t('containmentSubtitle')" padded>
    <div class="space-y-5">
      <div class="flex flex-wrap items-center gap-2">
        <el-input
          v-model="isolateId"
          size="small"
          class="flex-1 min-w-[180px]"
          :placeholder="t('isolatePlaceholder')"
          @keyup.enter="submitIsolate"
        />
        <el-button type="warning" plain size="small" @click="submitIsolate">
          {{ t('isolateButton') }}
        </el-button>
      </div>

      <div class="pt-4 hairline-t space-y-3">
        <div>
          <div class="text-[13px] font-semibold" style="color: var(--text-primary)">
            {{ t('panicLabel') }}
          </div>
          <p class="text-[12px] mt-0.5" style="color: var(--text-muted)">
            {{ t('panicDescription') }}
          </p>
        </div>
        <el-button
          :type="status.panicEnabled ? 'success' : 'danger'"
          plain
          size="small"
          @click="emit('togglePanic')"
        >
          {{ status.panicEnabled ? t('panicDisable') : t('panicEnable') }}
        </el-button>
      </div>
    </div>
  </SectionPanel>
</template>
