<script setup lang="ts">
import { ref } from 'vue'
import { CopyDocument, Key, Plus } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'
import type { JoinTokenItem, TransportAdapter } from '../../transport/adapter'

const props = defineProps<{
  tokens: JoinTokenItem[]
  adapter: TransportAdapter
}>()

const emit = defineEmits<{
  changed: []
}>()

const { t, formatTime } = useI18n()

const label = ref('')
const ttlHours = ref(24)
const maxUses = ref(5)
const creating = ref(false)
const issuedPlain = ref('')

async function createToken() {
  creating.value = true
  try {
    const res = await props.adapter.createJoinToken({
      label: label.value.trim() || 'edge-enrollment',
      role: 'edge-agent',
      ttl_hours: ttlHours.value,
      max_uses: maxUses.value,
    })
    issuedPlain.value = res.plain_token
    label.value = ''
    ElMessage.success(t('govTokenCreatedMsg'))
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  } finally {
    creating.value = false
  }
}

async function revoke(id: string) {
  try {
    await props.adapter.revokeJoinToken(id)
    ElMessage.warning(t('govTokenRevokedMsg'))
    emit('changed')
  } catch (err: any) {
    ElMessage.error(String(err?.message ?? err))
  }
}

async function copyCmd() {
  const hubOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:9443'
  const cmd = `matesec-cli join --hub ${hubOrigin} --token ${issuedPlain.value}`
  try {
    await navigator.clipboard.writeText(cmd)
    ElMessage.success(t('copiedSuccess'))
  } catch {
    ElMessage.info(cmd)
  }
}
</script>

<template>
  <SectionPanel :title="t('govTokensTitle')" :subtitle="t('govTokensSubtitle')">
    <div class="flex items-center gap-2 flex-wrap mb-3">
      <el-input
        v-model="label"
        size="small"
        class="!w-48"
        :placeholder="t('govTokenLabelPlaceholder')"
      />
      <el-input-number v-model="ttlHours" size="small" :min="0" :max="8760" class="!w-28" />
      <span class="text-[11.5px]" style="color: var(--text-muted)">{{ t('govTokenTtlHours') }}</span>
      <el-input-number v-model="maxUses" size="small" :min="0" :max="1000" class="!w-28" />
      <span class="text-[11.5px]" style="color: var(--text-muted)">{{ t('govTokenMaxUses') }}</span>
      <el-button size="small" type="primary" :icon="Plus" :loading="creating" @click="createToken">
        {{ t('govTokenCreateBtn') }}
      </el-button>
    </div>

    <div
      v-if="issuedPlain"
      class="mb-3 p-3 rounded-lg border flex items-center justify-between gap-2 flex-wrap"
      style="background-color: var(--bg-subtle); border-color: var(--accent)"
    >
      <div class="min-w-0">
        <div class="text-[11.5px] font-semibold flex items-center gap-1.5" style="color: var(--accent-text)">
          <el-icon><Key /></el-icon>
          <span>{{ t('govTokenOnceHint') }}</span>
        </div>
        <div class="font-mono-tech text-[12px] mt-1 break-all" style="color: var(--text-primary)">
          {{ issuedPlain }}
        </div>
      </div>
      <el-button size="small" type="primary" plain :icon="CopyDocument" @click="copyCmd">
        {{ t('govTokenCopyJoinBtn') }}
      </el-button>
    </div>

    <el-table :data="tokens" size="small" style="width: 100%" :empty-text="t('govTokensEmpty')">
      <el-table-column prop="label" :label="t('govColName')" min-width="140" />
      <el-table-column :label="t('govColPrefix')" min-width="130">
        <template #default="{ row }">
          <span class="font-mono-tech text-[11.5px]">{{ row.prefix }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('govColUsage')" width="100" align="center">
        <template #default="{ row }">
          <span class="font-mono-tech tabular-nums">
            {{ row.used_count }} / {{ row.max_uses || '∞' }}
          </span>
        </template>
      </el-table-column>
      <el-table-column :label="t('colStatus')" width="96" align="center">
        <template #default="{ row }">
          <el-tag size="small" :type="row.revoked ? 'info' : 'success'" effect="light">
            {{ row.revoked ? t('govTokenRevoked') : t('govTokenActive') }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('govColExpires')" min-width="130" align="right">
        <template #default="{ row }">
          <span class="tabular-nums text-[11.5px]" style="color: var(--text-muted)">
            {{ row.expires_at_ms > 0 ? formatTime(row.expires_at_ms, true) : '∞' }}
          </span>
        </template>
      </el-table-column>
      <el-table-column label="" width="90" align="right">
        <template #default="{ row }">
          <el-button
            v-if="!row.revoked"
            size="small"
            type="danger"
            plain
            @click="revoke(row.token_id)"
          >
            {{ t('govTokenRevokeBtn') }}
          </el-button>
        </template>
      </el-table-column>
    </el-table>
  </SectionPanel>
</template>
