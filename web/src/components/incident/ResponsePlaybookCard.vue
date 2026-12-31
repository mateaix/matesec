<script setup lang="ts">
import { ref } from 'vue'
import { VideoPlay } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'

const emit = defineEmits<{
  execute: [actions: string[]]
}>()

const { t } = useI18n()

const checked = ref<string[]>(['isolate', 'sync'])

function run() {
  if (!checked.value.length) return
  emit('execute', [...checked.value])
}
</script>

<template>
  <SectionPanel :title="t('responsePlaybookTitle')" padded>
    <template #actions>
      <el-tag size="small" effect="plain" type="primary">
        {{ t('responseRecommended') }}
      </el-tag>
    </template>

    <el-checkbox-group v-model="checked" class="!flex flex-col gap-2.5 w-full">
      <div
        class="flex items-center justify-between gap-2 px-3 py-2 rounded-md border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <el-checkbox value="isolate" class="!m-0 !h-auto flex-1 min-w-0">
          <span class="text-[12.5px] whitespace-normal leading-snug">{{ t('playbookIsolateSession') }}</span>
        </el-checkbox>
        <el-tag size="small" effect="plain" type="danger">{{ t('priorityHigh') }}</el-tag>
      </div>

      <div
        class="flex items-center justify-between gap-2 px-3 py-2 rounded-md border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <el-checkbox value="sync" class="!m-0 !h-auto flex-1 min-w-0">
          <span class="text-[12.5px] whitespace-normal leading-snug">{{ t('playbookSyncRules') }}</span>
        </el-checkbox>
        <el-tag size="small" effect="plain" type="warning">{{ t('priorityMedium') }}</el-tag>
      </div>

      <div
        class="flex items-center justify-between gap-2 px-3 py-2 rounded-md border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <el-checkbox value="export" class="!m-0 !h-auto flex-1 min-w-0">
          <span class="text-[12.5px] whitespace-normal leading-snug">{{ t('playbookExportReport') }}</span>
        </el-checkbox>
        <el-tag size="small" effect="plain" type="warning">{{ t('priorityMedium') }}</el-tag>
      </div>

      <div
        class="flex items-center justify-between gap-2 px-3 py-2 rounded-md border"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <el-checkbox value="panic" class="!m-0 !h-auto flex-1 min-w-0">
          <span class="text-[12.5px] whitespace-normal leading-snug">{{ t('playbookPanicBlock') }}</span>
        </el-checkbox>
        <el-tag size="small" effect="plain" type="info">{{ t('priorityLow') }}</el-tag>
      </div>
    </el-checkbox-group>

    <div class="mt-4">
      <el-button
        type="primary"
        size="small"
        class="w-full"
        :icon="VideoPlay"
        :disabled="!checked.length"
        @click="run"
      >
        {{ t('executePlaybook') }}
      </el-button>
    </div>
  </SectionPanel>
</template>
