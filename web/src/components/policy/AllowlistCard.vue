<script setup lang="ts">
import { ref } from 'vue'
import { Delete, Plus } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { AllowlistItem, TransportAdapter } from '../../transport/adapter'

const props = defineProps<{
  entries: AllowlistItem[]
  adapter: TransportAdapter
}>()

const emit = defineEmits<{
  changed: []
}>()

const { t, formatTime } = useI18n()

const kind = ref<'ip' | 'path_prefix'>('ip')
const value = ref('')
const note = ref('')
const saving = ref(false)

async function handleAdd() {
  const cleanVal = value.value.trim()
  if (!cleanVal) return
  saving.value = true
  try {
    const res = await props.adapter.addAllowlistEntry({
      kind: kind.value,
      value: cleanVal,
      note: note.value.trim(),
    })
    if (!res.ok) {
      ElMessage.error(res.error || 'Error')
      return
    }
    value.value = ''
    note.value = ''
    ElMessage.success(t('allowlistAddedMsg'))
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    saving.value = false
  }
}

async function handleDelete(id: string) {
  try {
    await props.adapter.deleteAllowlistEntry(id)
    ElMessage.success(t('allowlistDeletedMsg'))
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}
</script>

<template>
  <SectionPanel :title="t('allowlistTitle')" :subtitle="t('allowlistSubtitle')">
    <div class="flex items-center gap-2 flex-wrap mb-3">
      <el-select v-model="kind" size="small" class="!w-36">
        <el-option value="ip" :label="t('allowlistKindIp')" />
        <el-option value="path_prefix" :label="t('allowlistKindPath')" />
      </el-select>
      <el-input
        v-model="value"
        size="small"
        class="!w-56"
        :placeholder="kind === 'ip' ? '10.20.0.0/16' : '/healthz'"
        @keyup.enter="handleAdd"
      />
      <el-input
        v-model="note"
        size="small"
        class="!w-52"
        :placeholder="t('allowlistNotePlaceholder')"
        @keyup.enter="handleAdd"
      />
      <el-button
        type="primary"
        size="small"
        :icon="Plus"
        :loading="saving"
        @click="handleAdd"
      >
        {{ t('allowlistAddBtn') }}
      </el-button>
    </div>

    <el-table :data="entries" size="small" stripe :empty-text="t('allowlistEmpty')">
      <el-table-column :label="t('allowlistColKind')" width="130">
        <template #default="{ row }">
          <el-tag size="small" :type="row.kind === 'ip' ? 'success' : 'info'" effect="plain">
            {{ row.kind === 'ip' ? t('allowlistKindIp') : t('allowlistKindPath') }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="value" :label="t('allowlistColValue')" min-width="180">
        <template #default="{ row }">
          <code class="text-[12px] font-mono">{{ row.value }}</code>
        </template>
      </el-table-column>
      <el-table-column prop="note" :label="t('allowlistColNote')" min-width="180" show-overflow-tooltip />
      <el-table-column :label="t('colTime')" width="160">
        <template #default="{ row }">
          <span class="text-[11.5px]" style="color: var(--text-muted)">{{ formatTime(row.created_at_ms) }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colActions')" width="84" align="right">
        <template #default="{ row }">
          <el-button
            size="small"
            type="danger"
            text
            :icon="Delete"
            :aria-label="t('allowlistDeleteBtn')"
            @click="handleDelete(row.id)"
          />
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
