<script setup lang="ts">
import { useI18n } from '../../i18n'
import type { SecurityEvent } from '../../transport/adapter'

defineProps<{
  event: SecurityEvent | null
}>()

const open = defineModel<boolean>({ required: true })

const emit = defineEmits<{
  isolate: [sessionId: string]
}>()

const { t, formatTime, localizeAction } = useI18n()

function actionTagType(action: string): 'success' | 'danger' | 'warning' | 'info' {
  if (action === 'allow') return 'success'
  if (action === 'block') return 'danger'
  if (action === 'honey_loot' || action === 'honeyloot') return 'info'
  return 'warning'
}
</script>

<template>
  <el-drawer
    v-model="open"
    :title="t('eventDetailTitle')"
    size="460px"
  >
    <el-descriptions v-if="event" :column="1" border size="small">
      <el-descriptions-item :label="t('detailId')">
        <span class="font-mono-tech break-all">{{ event.id }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailTime')">
        <span class="tabular-nums">{{ formatTime(event.timeMs, true) }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('colAction')">
        <el-tag size="small" effect="light" :type="actionTagType(event.action)">
          {{ localizeAction(event.action) }}
        </el-tag>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailSession')">
        <span class="font-mono-tech">{{ event.sessionId }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailMethodPath')">
        <span class="font-mono-tech break-all">{{ event.method }} {{ event.path }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailMcpTool')">
        <span class="font-mono-tech">{{ event.mcpTool || t('notAvailable') }}</span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailMitre')">
        <span class="font-mono-tech" style="color: var(--status-dlp)">
          {{ event.mitreTactic || t('notAvailable') }} / {{ event.mitreTechnique || t('notAvailable') }}
        </span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailOwasp')">
        <span class="font-mono-tech" style="color: var(--status-honey)">
          {{ event.owaspLlm || t('notAvailable') }}
        </span>
      </el-descriptions-item>
      <el-descriptions-item :label="t('detailRules')">
        <span class="font-mono-tech">{{ event.matchedRules.join(', ') || t('notAvailable') }}</span>
      </el-descriptions-item>
      <el-descriptions-item v-if="event.reason" :label="t('detailReason')">
        {{ event.reason }}
      </el-descriptions-item>
    </el-descriptions>

    <template #footer>
      <div class="flex items-center justify-end gap-2">
        <el-button size="small" @click="open = false">
          {{ t('eventDetailClose') }}
        </el-button>
        <el-button
          v-if="event"
          type="primary"
          size="small"
          @click="emit('isolate', event.sessionId)"
        >
          {{ t('isolateThisSession') }}
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>
