<script setup lang="ts">
import { Lock } from '@element-plus/icons-vue'
import SectionPanel from '../common/SectionPanel.vue'
import type { TelemetryIntegrity, TelemetryMetaItem } from '../../transport/adapter'
import { useI18n } from '../../i18n'

defineProps<{
  integrity: TelemetryIntegrity
}>()

const { t } = useI18n()

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function formatMtime(secs: number): string {
  if (!secs) return '-'
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - secs)
  if (diff < 60) return `${diff}s`
  if (diff < 3600) return `${Math.floor(diff / 60)}m`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`
  return `${Math.floor(diff / 86400)}d`
}

function groupCols(items: TelemetryMetaItem[]) {
  return items
}
</script>

<template>
  <SectionPanel :title="t('hostIntegrityTitle')" :subtitle="t('hostIntegritySubtitle')" padded>
    <template #actions>
      <el-tag size="small" type="success" effect="plain" class="inline-flex items-center gap-1">
        <el-icon :size="12"><Lock /></el-icon>
        <span>{{ t('hostPrivacyBadge') }}</span>
      </el-tag>
    </template>

    <!-- Active Open Credential Handles (only when non-empty) -->
    <div
      v-if="integrity.open_cred_handles.length > 0"
      class="mb-4 p-3 rounded-lg border space-y-2"
      style="background-color: var(--bg-subtle); border-color: var(--el-color-danger-light-5)"
    >
      <div class="text-xs font-semibold" style="color: var(--text-primary)">
        {{ t('hostOpenHandlesTitle') }} ({{ integrity.open_cred_handles.length }})
      </div>
      <div class="flex flex-wrap gap-2">
        <el-tag
          v-for="(h, idx) in integrity.open_cred_handles"
          :key="`${h.process}-${h.pid}-${h.filename}-${idx}`"
          :type="h.trusted ? 'info' : 'danger'"
          size="small"
          effect="light"
        >
          {{ h.process }} ({{ h.pid }}) &rarr; {{ h.filename }}
        </el-tag>
      </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div
        v-for="group in [
          { key: 'persistence', title: t('hostPersistenceLabel'), count: integrity.persistence_count, items: groupCols(integrity.persistence_items) },
          { key: 'shell_rc', title: t('hostShellRcLabel'), count: integrity.shell_rc_count, items: groupCols(integrity.shell_rc_items) },
          { key: 'cred_dir', title: t('hostCredDirLabel'), count: integrity.cred_dir_count, items: groupCols(integrity.cred_items) },
        ]"
        :key="group.key"
        class="rounded-lg border p-3 flex flex-col gap-2"
        style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
      >
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold" style="color: var(--text-primary)">{{ group.title }}</span>
          <el-tag size="small" round effect="plain" class="tabular-nums">{{ group.count }}</el-tag>
        </div>

        <div v-if="group.items.length === 0" class="py-4 text-center text-xs" style="color: var(--text-muted)">
          {{ t('hostEmptyTable') }}
        </div>
        <div v-else class="space-y-1.5 max-h-[240px] overflow-y-auto soc-scroll pr-1">
          <div
            v-for="item in group.items"
            :key="item.path"
            class="flex items-center justify-between gap-2 px-2 py-1.5 rounded text-xs"
            style="background-color: var(--bg-surface)"
          >
            <div class="flex items-center gap-1.5 min-w-0">
              <el-tag v-if="item.risk === 'high'" size="small" type="danger" effect="light" class="!h-4 !px-1 !text-[10px] shrink-0">
                !
              </el-tag>
              <span class="truncate font-mono" style="color: var(--text-primary)" :title="item.path">{{ item.name }}</span>
            </div>
            <div class="flex items-center gap-2 shrink-0 text-[11px] font-mono tabular-nums" style="color: var(--text-muted)">
              <span>{{ item.mode_octal }}</span>
              <span>{{ formatSize(item.size) }}</span>
              <span>{{ formatMtime(item.modified_secs) }}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </SectionPanel>
</template>
